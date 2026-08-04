package dnsaddr

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

const defaultResolver = "1.1.1.1:53"

// Normalize validates a resolver address and adds the DNS port when omitted.
// Hostnames, IPv4 addresses, bracketed IPv6 addresses, and bare IPv6 addresses
// are accepted.
func Normalize(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return defaultResolver, nil
	}
	if strings.ContainsAny(addr, "\t\r\n /?#") {
		return "", fmt.Errorf("invalid resolver address %q", addr)
	}
	if strings.HasPrefix(addr, "[") != strings.Contains(addr, "]") {
		return "", fmt.Errorf("invalid resolver address %q", addr)
	}

	if host, port, err := net.SplitHostPort(addr); err == nil {
		if strings.TrimSpace(host) == "" {
			return "", fmt.Errorf("resolver host is required")
		}
		if err := validatePort(port); err != nil {
			return "", err
		}
		return net.JoinHostPort(strings.ToLower(host), port), nil
	}

	bare := strings.TrimPrefix(strings.TrimSuffix(addr, "]"), "[")
	if ip := net.ParseIP(bare); ip != nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	if strings.Contains(addr, ":") || strings.ContainsAny(addr, "[]") {
		return "", fmt.Errorf("invalid resolver address %q", addr)
	}
	return net.JoinHostPort(strings.ToLower(addr), "53"), nil
}

func validatePort(port string) error {
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("invalid resolver port %q", port)
	}
	return nil
}
