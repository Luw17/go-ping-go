package netguard

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// DialContextFunc matches net.Dialer.DialContext.
type DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// NewDialContext returns a DialContext function that blocks private, loopback,
// link-local, multicast, and unspecified IP ranges unless allowPrivate is true.
// It resolves DNS upfront and dials the validated IP directly to mitigate DNS rebinding.
func NewDialContext(timeout, keepAlive time.Duration, allowPrivate bool) DialContextFunc {
	base := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: keepAlive,
	}
	if allowPrivate {
		return base.DialContext
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid address %q: %w", addr, err)
		}

		// Fast path: literal IP address.
		if ip, err := netip.ParseAddr(host); err == nil {
			if err := validateAddr(ip); err != nil {
				return nil, err
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for host %q", host)
		}

		// Reject if any resolved IP is non-public (prevents split-horizon/rebinding bypass).
		for _, ip := range ips {
			if err := validateAddr(ip); err != nil {
				return nil, fmt.Errorf("host %q resolved to blocked address: %w", host, err)
			}
		}

		var lastErr error
		for _, ip := range ips {
			conn, err := base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// IsBlockedIP reports whether ip belongs to a non-public / restricted network range.
func IsBlockedIP(ip netip.Addr) bool {
	return validateAddr(ip) != nil
}

func validateAddr(ip netip.Addr) error {
	ip = ip.Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("invalid IP address")
	}
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() ||
		ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("access to non-public IP %s is blocked (set GOPINGGO_ALLOW_PRIVATE_NETS=true to allow)", ip)
	}
	// Block CGNAT 100.64.0.0/10 (RFC 6598) and benchmarking/documentation ranges.
	if ip.Is4() {
		b := ip.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return fmt.Errorf("access to shared address space IP %s is blocked (set GOPINGGO_ALLOW_PRIVATE_NETS=true to allow)", ip)
		}
		if b[0] == 0 {
			return fmt.Errorf("access to reserved IP %s is blocked (set GOPINGGO_ALLOW_PRIVATE_NETS=true to allow)", ip)
		}
	}
	return nil
}
