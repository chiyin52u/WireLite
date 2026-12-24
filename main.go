package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"wirelite/api"
	"wirelite/config"
	"wirelite/database"
	"wirelite/service"
	"wirelite/web"
	"wirelite/wireguard"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "wirelite: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	configPath := flag.String("config", config.DefaultPath, "path to config file")
	flag.Parse()

	cfg, created, err := config.LoadOrCreate(*configPath)
	if err != nil {
		return err
	}

	logger := newLogger(cfg.Log.Level)
	if created {
		logger.Info("created default config", "path", *configPath)
	}

	generated, err := cfg.EnsureSecrets()
	if err != nil {
		return err
	}
	if generated {
		if err := cfg.Save(*configPath); err != nil {
			return err
		}
		logger.Info("generated admin password", "path", *configPath)
	} else if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.Admin.Password == "" {
		return fmt.Errorf("admin.password is required")
	}

	if cfg.Log.Level == "debug" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	db, err := database.Open(cfg.Database.Path)
	if err != nil {
		return err
	}
	defer db.Close()

	var controller wireguard.Controller
	manager, err := wireguard.Open()
	if err != nil {
		logger.Warn("wireguard control unavailable", "error", err.Error())
		controller = wireguard.Unavailable{Reason: "wireguard control unavailable"}
	} else {
		controller = manager
		defer manager.Close()
	}

	clients := service.NewClientService(
		db,
		controller,
		cfg.WireGuard.Interface,
		cfg.WireGuard.Network,
		cfg.WireGuard.ServerAddress,
		cfg.Backup.Dir,
	)
	clients.SetProfile(service.ClientProfile{
		Endpoint:            cfg.WireGuard.Endpoint,
		DNS:                 cfg.WireGuard.DNS,
		AllowedIPs:          cfg.WireGuard.AllowedIPs,
		ListenPort:          cfg.WireGuard.ListenPort,
		PersistentKeepalive: cfg.WireGuard.PersistentKeepalive,
	})
	if cfg.WireGuard.Endpoint == "" {
		logger.Warn("wireguard.endpoint is empty; client config generation is disabled until it is set")
	}
	if err := clients.EnsureServerKeys(); err != nil {
		return err
	}
	if err := clients.EnsureListenPort(); err != nil {
		logger.Warn("wireguard listen port sync skipped", "error", err.Error())
	}
	if err := clients.SyncPeers(); err != nil {
		logger.Warn("wireguard peer sync skipped", "error", err.Error())
	}

	traffic := service.NewTrafficService(db, clients, controller)
	if err := traffic.Collect(); err != nil {
		logger.Warn("initial traffic collect skipped", "error", err.Error())
	}
	settings := service.NewSettingsService(*configPath, cfg, db, clients, controller)

	status := clients.InterfaceStatus()
	logger.Info("wireguard interface detection", "interface", status.Interface, "exists", status.Exists)

	webFS, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return fmt.Errorf("load embedded ui: %w", err)
	}

	stopCollect := make(chan struct{})
	go collectTraffic(logger, traffic, stopCollect)

	server := &http.Server{
		Addr: cfg.Addr(),
		Handler: api.NewRouter(api.Dependencies{
			DB:       db,
			Auth:     service.NewAuth(cfg.Admin.Password),
			Clients:  clients,
			Traffic:  traffic,
			Settings: settings,
			WebFS:    webFS,
		}),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("wirelite started", "addr", cfg.Addr(), "database", cfg.Database.Path)
		if serveErr := server.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errCh:
		if err != nil {
			close(stopCollect)
			return fmt.Errorf("http server: %w", err)
		}
	case sig := <-stop:
		logger.Info("shutting down", "signal", sig.String())
	}
	close(stopCollect)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		return fmt.Errorf("shutdown: %w", err)
	}
	return nil
}

func collectTraffic(logger *slog.Logger, traffic *service.TrafficService, stop <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			if err := traffic.Collect(); err != nil {
				logger.Warn("traffic collect failed", "error", err.Error())
			}
		}
	}
}

func newLogger(level string) *slog.Logger {
	var lv slog.Level
	switch level {
	case "debug":
		lv = slog.LevelDebug
	case "warn":
		lv = slog.LevelWarn
	case "error":
		lv = slog.LevelError
	default:
		lv = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lv}))
}
