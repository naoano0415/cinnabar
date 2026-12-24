// Package socks5 implements RFC 1928 / RFC 1929 SOCKS5 TCP CONNECT and UDP ASSOCIATE
// transports for bedrock-core, while keeping loopback/local traffic direct.
package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const (
	// EnvVar is the environment variable carrying the active SOCKS5 proxy URL.
	EnvVar = "CINNABAR_SOCKS5_PROXY"

	defaultPort = 1080

	version5       = 0x05
	authNoAuth     = 0x00
	authUserPass   = 0x02
	authNoAccept   = 0xFF
	userPassVer    = 0x01
	cmdConnect     = 0x01
	cmdUDPAssoc    = 0x03
	atypIPv4       = 0x01
	atypDomain     = 0x03
	atypIPv6       = 0x04
	replySucceeded = 0x00
)

var (
	// ErrAuthFailed indicates RFC 1929 username/password authentication was rejected.
	ErrAuthFailed = errors.New("socks5: authentication failed")
	// ErrUDPNotSupported indicates the SOCKS5 proxy rejected UDP ASSOCIATE.
	ErrUDPNotSupported = errors.New("socks5: proxy server does not support UDP ASSOCIATE")
	// ErrFragmentedPacket indicates an unsupported fragmented SOCKS5 UDP datagram (FRAG != 0).
	ErrFragmentedPacket = errors.New("socks5: fragmented UDP datagrams are not supported")
)

// Config describes a validated SOCKS5 proxy endpoint.
type Config struct {
	Host     string
	Port     uint16
	Username string
	Password string
}

// ParseURL parses a SOCKS5 proxy specification such as "socks5://user:pass@127.0.0.1:1080"
// or "socks5h://host:1080". An empty or whitespace-only string returns (nil, nil).
func ParseURL(raw string) (*Config, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !strings.Contains(trimmed, "://") {
		trimmed = "socks5://" + trimmed
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid proxy URL: %w", err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "socks5" && scheme != "socks5h" {
		return nil, fmt.Errorf("socks5: unsupported proxy scheme %q (expected socks5 or socks5h)", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("socks5: proxy host is required")
	}
	port := uint16(defaultPort)
	if portStr := parsed.Port(); portStr != "" {
		n, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || n == 0 {
			return nil, fmt.Errorf("socks5: invalid proxy port %q", portStr)
		}
		port = uint16(n)
	}
	var user, pass string
	if parsed.User != nil {
		user = parsed.User.Username()
		pass, _ = parsed.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return nil, errors.New("socks5: username and password must be at most 255 bytes")
		}
	}
	return &Config{
		Host:     host,
		Port:     port,
		Username: user,
		Password: pass,
	}, nil
}

// Address returns the proxy host:port.
func (c *Config) Address() string {
	if c == nil {
		return ""
	}
	return net.JoinHostPort(c.Host, strconv.Itoa(int(c.Port)))
}

// Redacted returns a log-safe URL with credentials hidden.
func (c *Config) Redacted() string {
	if c == nil {
		return ""
	}
	if c.Username != "" || c.Password != "" {
		return fmt.Sprintf("socks5://***@%s", c.Address())
	}
	return fmt.Sprintf("socks5://%s", c.Address())
}

// IsLoopbackAddr reports whether addr targets localhost or a loopback IP, which must never be
// routed through a proxy.
func IsLoopbackAddr(addr string) bool {
	host := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// handshake opens a TCP connection to the SOCKS5 proxy, negotiates authentication, sends cmd
// for targetHost:targetPort, and returns the control connection plus the proxy's bound address.
func handshake(ctx context.Context, dialer *net.Dialer, cfg *Config, cmd byte, targetHost string, targetPort uint16) (net.Conn, string, uint16, error) {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	conn, err := dialer.DialContext(ctx, "tcp", cfg.Address())
	if err != nil {
		return nil, "", 0, fmt.Errorf("socks5: connect to proxy %s: %w", cfg.Address(), err)
	}
	// Honor ctx cancellation during the handshake.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer func() {
		if !stopCancel() && ctx.Err() != nil {
			_ = conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
		defer func() { _ = conn.SetDeadline(timeZero) }()
	}

	if err := negotiateAuth(conn, cfg); err != nil {
		_ = conn.Close()
		return nil, "", 0, err
	}
	req, err := encodeRequest(cmd, targetHost, targetPort)
	if err != nil {
		_ = conn.Close()
		return nil, "", 0, err
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, "", 0, fmt.Errorf("socks5: write request: %w", err)
	}
	bndHost, bndPort, err := readReply(conn, cmd)
	if err != nil {
		_ = conn.Close()
		return nil, "", 0, err
	}
	return conn, bndHost, bndPort, nil
}

func negotiateAuth(conn net.Conn, cfg *Config) error {
	hasCreds := cfg.Username != "" || cfg.Password != ""
	var greeting []byte
	if hasCreds {
		greeting = []byte{version5, 2, authNoAuth, authUserPass}
	} else {
		greeting = []byte{version5, 1, authNoAuth}
	}
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("socks5: write greeting: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("socks5: read method selection: %w", err)
	}
	if resp[0] != version5 {
		return fmt.Errorf("socks5: unexpected proxy version 0x%02x", resp[0])
	}
	switch resp[1] {
	case authNoAuth:
		return nil
	case authUserPass:
		if !hasCreds {
			return fmt.Errorf("%w: proxy requires username/password", ErrAuthFailed)
		}
		buf := make([]byte, 0, 3+len(cfg.Username)+len(cfg.Password))
		buf = append(buf, userPassVer, byte(len(cfg.Username)))
		buf = append(buf, cfg.Username...)
		buf = append(buf, byte(len(cfg.Password)))
		buf = append(buf, cfg.Password...)
		if _, err := conn.Write(buf); err != nil {
			return fmt.Errorf("socks5: write credentials: %w", err)
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return fmt.Errorf("socks5: read auth response: %w", err)
		}
		if authResp[1] != 0x00 {
			return fmt.Errorf("%w (status 0x%02x)", ErrAuthFailed, authResp[1])
		}
		return nil
	case authNoAccept:
		return fmt.Errorf("%w: no acceptable authentication methods", ErrAuthFailed)
	default:
		return fmt.Errorf("socks5: unsupported auth method 0x%02x", resp[1])
	}
}

func encodeAddr(host string, port uint16) ([]byte, error) {
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = make([]byte, 0, 1+net.IPv4len+2)
			out = append(out, atypIPv4)
			out = append(out, v4...)
		} else {
			v6 := ip.To16()
			out = make([]byte, 0, 1+net.IPv6len+2)
			out = append(out, atypIPv6)
			out = append(out, v6...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("socks5: invalid target host length %d", len(host))
		}
		out = make([]byte, 0, 1+1+len(host)+2)
		out = append(out, atypDomain, byte(len(host)))
		out = append(out, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out = append(out, portBuf[:]...)
	return out, nil
}

func encodeRequest(cmd byte, host string, port uint16) ([]byte, error) {
	addrBytes, err := encodeAddr(host, port)
	if err != nil {
		return nil, err
	}
	req := make([]byte, 0, 3+len(addrBytes))
	req = append(req, version5, cmd, 0x00)
	req = append(req, addrBytes...)
	return req, nil
}

func readReply(r io.Reader, cmd byte) (string, uint16, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return "", 0, fmt.Errorf("socks5: read reply header: %w", err)
	}
	if header[0] != version5 {
		return "", 0, fmt.Errorf("socks5: unexpected reply version 0x%02x", header[0])
	}
	if header[1] != replySucceeded {
		return "", 0, replyError(header[1], cmd)
	}
	var host string
	switch header[3] {
	case atypIPv4:
		var ip [net.IPv4len]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, fmt.Errorf("socks5: read IPv4 bind address: %w", err)
		}
		host = net.IP(ip[:]).String()
	case atypIPv6:
		var ip [net.IPv6len]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, fmt.Errorf("socks5: read IPv6 bind address: %w", err)
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", 0, fmt.Errorf("socks5: read domain bind length: %w", err)
		}
		domain := make([]byte, lenBuf[0])
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", 0, fmt.Errorf("socks5: read domain bind address: %w", err)
		}
		host = string(domain)
	default:
		return "", 0, fmt.Errorf("socks5: unknown address type 0x%02x", header[3])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, fmt.Errorf("socks5: read bind port: %w", err)
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), nil
}

func replyError(code byte, cmd byte) error {
	switch code {
	case 0x01:
		return errors.New("socks5: general SOCKS server failure")
	case 0x02:
		return errors.New("socks5: connection not allowed by ruleset")
	case 0x03:
		return errors.New("socks5: network unreachable")
	case 0x04:
		return errors.New("socks5: host unreachable")
	case 0x05:
		return errors.New("socks5: connection refused")
	case 0x06:
		return errors.New("socks5: TTL expired")
	case 0x07:
		if cmd == cmdUDPAssoc {
			return ErrUDPNotSupported
		}
		return errors.New("socks5: command not supported")
	case 0x08:
		return errors.New("socks5: address type not supported")
	default:
		return fmt.Errorf("socks5: server rejected request (code 0x%02x)", code)
	}
}
