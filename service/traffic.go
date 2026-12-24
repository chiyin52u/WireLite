package service

import (
	"sync"
	"time"

	"wirelite/database"
	"wirelite/wireguard"
)

const trafficHistoryKeep = 7 * 24 * time.Hour

// TrafficClient is one client's accumulated traffic.
type TrafficClient struct {
	ID            int64  `json:"id"`
	Name          string `json:"name"`
	UploadBytes   int64  `json:"upload_bytes"`
	DownloadBytes int64  `json:"download_bytes"`
}

// TrafficSummary is the traffic page payload.
type TrafficSummary struct {
	UploadBytes   int64                    `json:"upload_bytes"`
	DownloadBytes int64                    `json:"download_bytes"`
	OnlineClients int                      `json:"online_clients"`
	Clients       []TrafficClient          `json:"clients"`
	History       []database.TrafficSample `json:"-"`
}

// TrafficPoint is a chart sample.
type TrafficPoint struct {
	SampledAt     time.Time `json:"sampled_at"`
	UploadBytes   int64     `json:"upload_bytes"`
	DownloadBytes int64     `json:"download_bytes"`
}

// TrafficReport combines totals and history for the UI.
type TrafficReport struct {
	UploadBytes   int64           `json:"upload_bytes"`
	DownloadBytes int64           `json:"download_bytes"`
	OnlineClients int             `json:"online_clients"`
	Clients       []TrafficClient `json:"clients"`
	History       []TrafficPoint  `json:"history"`
}

// TrafficService collects WireGuard counters and stores history.
type TrafficService struct {
	db      *database.DB
	clients *ClientService
	wg      wireguard.Controller
	mu      sync.Mutex
}

// NewTrafficService constructs the traffic collector.
func NewTrafficService(db *database.DB, clients *ClientService, wg wireguard.Controller) *TrafficService {
	return &TrafficService{db: db, clients: clients, wg: wg}
}

// Collect reads live counters, handles resets, and stores a history sample.
func (s *TrafficService) Collect() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	clients, err := s.db.ListClients()
	if err != nil {
		return err
	}
	iface, _, _, _ := s.clients.Runtime()
	live := map[string]wireguard.Peer{}
	status := s.wg.Detect(iface)
	if status.Exists {
		peers, err := s.wg.Peers(iface)
		if err != nil {
			return err
		}
		for _, peer := range peers {
			live[peer.PublicKey] = peer
		}
	}

	var upload, download int64
	for _, client := range clients {
		counter, err := s.db.GetTrafficCounter(client.ID)
		if err != nil {
			return err
		}
		if counter == nil {
			counter = &database.TrafficCounter{ClientID: client.ID}
		}
		peer, seen := live[client.PublicKey]
		if seen {
			counter.TotalRx += deltaBytes(counter.LastRx, peer.ReceiveBytes)
			counter.TotalTx += deltaBytes(counter.LastTx, peer.TransmitBytes)
			counter.LastRx = peer.ReceiveBytes
			counter.LastTx = peer.TransmitBytes
			if err := s.db.SaveTrafficCounter(*counter); err != nil {
				return err
			}
		}
		upload += counter.TotalRx
		download += counter.TotalTx
	}

	now := time.Now().UTC()
	if err := s.db.InsertTrafficSample(database.TrafficSample{
		SampledAt:     now,
		UploadBytes:   upload,
		DownloadBytes: download,
	}); err != nil {
		return err
	}
	return s.db.DeleteTrafficHistoryBefore(now.Add(-trafficHistoryKeep))
}

// Report returns totals, per-client traffic, and recent history.
func (s *TrafficService) Report(hours int) (*TrafficReport, error) {
	if hours <= 0 {
		hours = 24
	}
	views, err := s.clients.List()
	if err != nil {
		return nil, err
	}
	report := &TrafficReport{
		Clients: make([]TrafficClient, 0, len(views)),
		History: []TrafficPoint{},
	}
	for _, view := range views {
		report.UploadBytes += view.UploadBytes
		report.DownloadBytes += view.DownloadBytes
		if view.Online {
			report.OnlineClients++
		}
		report.Clients = append(report.Clients, TrafficClient{
			ID:            view.ID,
			Name:          view.Name,
			UploadBytes:   view.UploadBytes,
			DownloadBytes: view.DownloadBytes,
		})
	}
	samples, err := s.db.ListTrafficHistory(time.Now().UTC().Add(-time.Duration(hours) * time.Hour))
	if err != nil {
		return nil, err
	}
	for _, sample := range samples {
		report.History = append(report.History, TrafficPoint{
			SampledAt:     sample.SampledAt,
			UploadBytes:   sample.UploadBytes,
			DownloadBytes: sample.DownloadBytes,
		})
	}
	return report, nil
}

func deltaBytes(previous, current int64) int64 {
	if current < previous {
		return current
	}
	return current - previous
}
