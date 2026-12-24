package socks5

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"time"
)

var timeZero time.Time

// TCPDialer dials TCP connections through a SOCKS5 proxy while bypassing loopback addresses.
type TCPDialer struct {
	Config *Config
	Direct *net.Dialer
}

func (d *TCPDialer) direct() *net.Dialer {
	if d != nil && d.Direct != nil {
		return d.Direct
	}
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
}

// DialContext dials address over TCP via the configured SOCKS5 proxy, or directly for loopback
// addresses or when Config is nil.
func (d *TCPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if d == nil || d.Config == nil || IsLoopbackAddr(address) {
		return d.direct().DialContext(ctx, network, address)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid target address %q: %w", address, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("socks5: invalid target port %q", portStr)
	}
	conn, _, _, err := handshake(ctx, d.direct(), d.Config, cmdConnect, host, uint16(portNum))
	if err != nil {
		return nil, err
	}
	return conn, nil
}
