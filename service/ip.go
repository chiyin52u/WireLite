package service

import (
	"encoding/binary"
	"fmt"
	"net"
)

// NextAddress allocates the next free client IPv4 address in the VPN network.
func NextAddress(cidr, serverAddress string, used []string) (string, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("invalid vpn network")
	}
	networkIP := network.IP.To4()
	if networkIP == nil {
		return "", fmt.Errorf("vpn network must be ipv4")
	}
	mask := binary.BigEndian.Uint32(network.Mask)
	start := binary.BigEndian.Uint32(networkIP)
	broadcast := start | ^mask
	server := net.ParseIP(serverAddress).To4()
	if server == nil {
		return "", fmt.Errorf("invalid server address")
	}
	serverInt := binary.BigEndian.Uint32(server)

	taken := map[uint32]struct{}{
		start:     {},
		broadcast: {},
		serverInt: {},
	}
	for _, value := range used {
		ip := net.ParseIP(value).To4()
		if ip == nil {
			continue
		}
		taken[binary.BigEndian.Uint32(ip)] = struct{}{}
	}

	for candidate := start + 1; candidate < broadcast; candidate++ {
		if _, exists := taken[candidate]; exists {
			continue
		}
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, candidate)
		return ip.String(), nil
	}
	return "", fmt.Errorf("vpn address pool is exhausted")
}
