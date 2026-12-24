package socks5

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

var activeConfig atomic.Pointer[Config]

// SetDefault installs cfg as the process-wide SOCKS5 configuration (nil disables proxying).
func SetDefault(cfg *Config) {
	activeConfig.Store(cfg)
}

// Default returns the active process-wide SOCKS5 configuration, or nil when disabled.
func Default() *Config {
	return activeConfig.Load()
}

// ConfigureTransport attaches a SOCKS5-aware DialContext to transport (preserving loopback direct
// routing) when cfg is non-nil.
func ConfigureTransport(transport *http.Transport, cfg *Config) {
	if transport == nil || cfg == nil {
		return
	}
	transport.Proxy = nil
	transport.DialContext = (&TCPDialer{
		Config: cfg,
		Direct: &net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		},
	}).DialContext
}

// ApplyDefault installs cfg as the process-wide SOCKS5 config and configures http.DefaultTransport
// so go-xsapi, go-playfab, oauth2, gophertunnel services and NetherNet HTTP signaling route TCP
// through the proxy while keeping loopback direct.
func ApplyDefault(cfg *Config) {
	SetDefault(cfg)
	if cfg == nil {
		return
	}
	if transport := unwrapHTTPTransport(http.DefaultTransport); transport != nil {
		ConfigureTransport(transport, cfg)
	}
}

func unwrapHTTPTransport(rt http.RoundTripper) *http.Transport {
	if t, ok := rt.(*http.Transport); ok {
		return t
	}
	if u, ok := rt.(interface{ Unwrap() http.RoundTripper }); ok {
		return unwrapHTTPTransport(u.Unwrap())
	}
	return nil
}

// DynamicTCPDialContext dials TCP using the currently active default SOCKS5 config (or direct if
// unset or loopback).
func DynamicTCPDialContext(direct *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		cfg := Default()
		if cfg == nil || IsLoopbackAddr(address) {
			if direct == nil {
				direct = &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			}
			return direct.DialContext(ctx, network, address)
		}
		return (&TCPDialer{Config: cfg, Direct: direct}).DialContext(ctx, network, address)
	}
}

// RakNetUpstreamDialer implements go-raknet's UpstreamDialer interface using the active SOCKS5
// UDP ASSOCIATE configuration.
type RakNetUpstreamDialer struct {
	Config *Config
}

// DialContext dials UDP to address through the configured SOCKS5 proxy, or directly for loopback.
func (d RakNetUpstreamDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	cfg := d.Config
	if cfg == nil {
		cfg = Default()
	}
	return DialUDP(ctx, cfg, network, address)
}
