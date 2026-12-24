package socks5

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"time"
)

// EncodeUDPDatagram wraps payload in an RFC 1928 SOCKS5 UDP request header for targetHost:targetPort.
func EncodeUDPDatagram(targetHost string, targetPort uint16, payload []byte) ([]byte, error) {
	addrBytes, err := encodeAddr(targetHost, targetPort)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 3+len(addrBytes)+len(payload))
	// RSV (2 bytes = 0x0000), FRAG (1 byte = 0x00)
	out = append(out, 0x00, 0x00, 0x00)
	out = append(out, addrBytes...)
	out = append(out, payload...)
	return out, nil
}

// EncodeUDPAddr wraps payload for a net.Addr target.
func EncodeUDPAddr(addr net.Addr, payload []byte) ([]byte, error) {
	if addr == nil {
		return nil, errors.New("socks5: nil UDP destination address")
	}
	if udpAddr, ok := addr.(*net.UDPAddr); ok {
		if udpAddr.Port <= 0 || udpAddr.Port > 65535 {
			return nil, fmt.Errorf("socks5: invalid UDP port %d", udpAddr.Port)
		}
		return EncodeUDPDatagram(udpAddr.IP.String(), uint16(udpAddr.Port), payload)
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid UDP destination %q: %w", addr.String(), err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("socks5: invalid UDP port %q", portStr)
	}
	return EncodeUDPDatagram(host, uint16(port), payload)
}

// DecodeUDPDatagram parses an RFC 1928 SOCKS5 UDP datagram, returning the decoded source host,
// port, *net.UDPAddr (when host is an IP), and payload slice.
func DecodeUDPDatagram(datagram []byte) (addr *net.UDPAddr, host string, port uint16, payload []byte, err error) {
	if len(datagram) < 4 {
		return nil, "", 0, nil, errors.New("socks5: UDP datagram too short")
	}
	if datagram[2] != 0x00 {
		return nil, "", 0, nil, ErrFragmentedPacket
	}
	offset := 4
	switch datagram[3] {
	case atypIPv4:
		if len(datagram) < offset+net.IPv4len+2 {
			return nil, "", 0, nil, errors.New("socks5: truncated IPv4 UDP header")
		}
		ip := make(net.IP, net.IPv4len)
		copy(ip, datagram[offset:offset+net.IPv4len])
		offset += net.IPv4len
		port = binary.BigEndian.Uint16(datagram[offset : offset+2])
		offset += 2
		return &net.UDPAddr{IP: ip, Port: int(port)}, ip.String(), port, datagram[offset:], nil
	case atypIPv6:
		if len(datagram) < offset+net.IPv6len+2 {
			return nil, "", 0, nil, errors.New("socks5: truncated IPv6 UDP header")
		}
		ip := make(net.IP, net.IPv6len)
		copy(ip, datagram[offset:offset+net.IPv6len])
		offset += net.IPv6len
		port = binary.BigEndian.Uint16(datagram[offset : offset+2])
		offset += 2
		return &net.UDPAddr{IP: ip, Port: int(port)}, ip.String(), port, datagram[offset:], nil
	case atypDomain:
		if len(datagram) < offset+1 {
			return nil, "", 0, nil, errors.New("socks5: truncated domain UDP header")
		}
		domainLen := int(datagram[offset])
		offset++
		if len(datagram) < offset+domainLen+2 {
			return nil, "", 0, nil, errors.New("socks5: truncated domain UDP address")
		}
		host = string(datagram[offset : offset+domainLen])
		offset += domainLen
		port = binary.BigEndian.Uint16(datagram[offset : offset+2])
		offset += 2
		var udpAddr *net.UDPAddr
		if ip := net.ParseIP(host); ip != nil {
			udpAddr = &net.UDPAddr{IP: ip, Port: int(port)}
		}
		return udpAddr, host, port, datagram[offset:], nil
	default:
		return nil, "", 0, nil, fmt.Errorf("socks5: unknown UDP address type 0x%02x", datagram[3])
	}
}

// PacketConn implements net.PacketConn over an RFC 1928 SOCKS5 UDP ASSOCIATE relay.
type PacketConn struct {
	tcpConn   net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
	closeOnce sync.Once
	closeErr  error
	readBufMu sync.Mutex
	readBuf   []byte
}

// DialPacketConn establishes a SOCKS5 UDP ASSOCIATE session and returns a net.PacketConn that
// encapsulates/decapsulates datagrams through the proxy's UDP relay.
func DialPacketConn(ctx context.Context, cfg *Config) (*PacketConn, error) {
	if cfg == nil {
		return nil, errors.New("socks5: nil config")
	}
	tcpConn, bndHost, bndPort, err := handshake(ctx, nil, cfg, cmdUDPAssoc, "0.0.0.0", 0)
	if err != nil {
		return nil, err
	}
	if bndPort == 0 {
		_ = tcpConn.Close()
		return nil, errors.New("socks5: proxy returned UDP relay port 0")
	}
	// RFC 1928: if the server returns 0.0.0.0 or ::, use the proxy's TCP remote IP.
	if ip := net.ParseIP(bndHost); ip != nil && ip.IsUnspecified() {
		if remoteHost, _, splitErr := net.SplitHostPort(tcpConn.RemoteAddr().String()); splitErr == nil {
			bndHost = remoteHost
		} else {
			bndHost = cfg.Host
		}
	}
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(bndHost, strconv.Itoa(int(bndPort))))
	if err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5: resolve UDP relay %s:%d: %w", bndHost, bndPort, err)
	}
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		_ = tcpConn.Close()
		return nil, fmt.Errorf("socks5: open local UDP socket: %w", err)
	}
	pc := &PacketConn{
		tcpConn:   tcpConn,
		udpConn:   udpConn,
		relayAddr: relayAddr,
		readBuf:   make([]byte, 65535),
	}
	// Per RFC 1928, a UDP association terminates when its TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, tcpConn)
		_ = pc.Close()
	}()
	return pc, nil
}

// ReadFrom reads a decapsulated UDP datagram from the SOCKS5 relay.
func (c *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readBufMu.Lock()
	defer c.readBufMu.Unlock()
	for {
		n, _, err := c.udpConn.ReadFromUDP(c.readBuf)
		if err != nil {
			return 0, nil, err
		}
		addr, host, port, payload, err := DecodeUDPDatagram(c.readBuf[:n])
		if err != nil {
			// RFC 1928: silently drop fragmented or malformed datagrams.
			continue
		}
		copied := copy(p, payload)
		if addr != nil {
			return copied, addr, nil
		}
		return copied, domainAddr{host: host, port: port}, nil
	}
}

// WriteTo encapsulates p and sends it to addr through the SOCKS5 UDP relay.
func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	datagram, err := EncodeUDPAddr(addr, p)
	if err != nil {
		return 0, err
	}
	if _, err := c.udpConn.WriteToUDP(datagram, c.relayAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Close terminates both the local UDP socket and the TCP control connection.
func (c *PacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = errors.Join(c.udpConn.Close(), c.tcpConn.Close())
	})
	return c.closeErr
}

func (c *PacketConn) LocalAddr() net.Addr                { return c.udpConn.LocalAddr() }
func (c *PacketConn) SetDeadline(t time.Time) error      { return c.udpConn.SetDeadline(t) }
func (c *PacketConn) SetReadDeadline(t time.Time) error  { return c.udpConn.SetReadDeadline(t) }
func (c *PacketConn) SetWriteDeadline(t time.Time) error { return c.udpConn.SetWriteDeadline(t) }

type domainAddr struct {
	host string
	port uint16
}

func (a domainAddr) Network() string { return "udp" }
func (a domainAddr) String() string  { return net.JoinHostPort(a.host, strconv.Itoa(int(a.port))) }

// UDPConn adapts a PacketConn to a connected net.Conn targeting one remote host:port,
// suitable for go-raknet's UpstreamDialer.
type UDPConn struct {
	pc         *PacketConn
	targetHost string
	targetPort uint16
	remoteAddr net.Addr
}

// DialUDP returns a net.Conn for RakNet UDP traffic to address through cfg, or a direct UDP
// connection when cfg is nil or address is loopback.
func DialUDP(ctx context.Context, cfg *Config, network, address string) (net.Conn, error) {
	if cfg == nil || IsLoopbackAddr(address) {
		return (&net.Dialer{}).DialContext(ctx, network, address)
	}
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid UDP target %q: %w", address, err)
	}
	portNum, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || portNum == 0 {
		return nil, fmt.Errorf("socks5: invalid UDP target port %q", portStr)
	}
	pc, err := DialPacketConn(ctx, cfg)
	if err != nil {
		return nil, err
	}
	var remote net.Addr
	if ip := net.ParseIP(host); ip != nil {
		remote = &net.UDPAddr{IP: ip, Port: int(portNum)}
	} else {
		remote = domainAddr{host: host, port: uint16(portNum)}
	}
	return &UDPConn{
		pc:         pc,
		targetHost: host,
		targetPort: uint16(portNum),
		remoteAddr: remote,
	}, nil
}

func (c *UDPConn) Read(b []byte) (int, error) {
	n, _, err := c.pc.ReadFrom(b)
	return n, err
}

func (c *UDPConn) Write(b []byte) (int, error) {
	datagram, err := EncodeUDPDatagram(c.targetHost, c.targetPort, b)
	if err != nil {
		return 0, err
	}
	if _, err := c.pc.udpConn.WriteToUDP(datagram, c.pc.relayAddr); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *UDPConn) Close() error                       { return c.pc.Close() }
func (c *UDPConn) LocalAddr() net.Addr                { return c.pc.LocalAddr() }
func (c *UDPConn) RemoteAddr() net.Addr               { return c.remoteAddr }
func (c *UDPConn) SetDeadline(t time.Time) error      { return c.pc.SetDeadline(t) }
func (c *UDPConn) SetReadDeadline(t time.Time) error  { return c.pc.SetReadDeadline(t) }
func (c *UDPConn) SetWriteDeadline(t time.Time) error { return c.pc.SetWriteDeadline(t) }
