package socks5

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseURL(t *testing.T) {
	cfg, err := ParseURL("")
	if err != nil || cfg != nil {
		t.Fatalf("ParseURL(\"\") = (%v, %v), want (nil, nil)", cfg, err)
	}

	cfg, err = ParseURL("socks5://alice:s3cr3t@proxy.example.test:1081")
	if err != nil {
		t.Fatalf("ParseURL valid: %v", err)
	}
	if cfg.Host != "proxy.example.test" || cfg.Port != 1081 || cfg.Username != "alice" || cfg.Password != "s3cr3t" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	if got := cfg.Redacted(); got != "socks5://***@proxy.example.test:1081" {
		t.Fatalf("Redacted() = %q", got)
	}

	cfg, err = ParseURL("socks5h://127.0.0.1")
	if err != nil {
		t.Fatalf("ParseURL default port: %v", err)
	}
	if cfg.Port != 1080 || cfg.Redacted() != "socks5://127.0.0.1:1080" {
		t.Fatalf("unexpected default port config: %+v", cfg)
	}

	for _, bad := range []string{"http://127.0.0.1:8080", "socks5://:1080", "socks5://host:0", "socks5://host:99999"} {
		if _, err := ParseURL(bad); err == nil {
			t.Fatalf("ParseURL(%q) succeeded, want error", bad)
		}
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	for _, local := range []string{"localhost:19132", "LOCALHOST", "127.0.0.1:80", "127.0.0.2:1234", "[::1]:19132", "::1"} {
		if !IsLoopbackAddr(local) {
			t.Fatalf("IsLoopbackAddr(%q) = false, want true", local)
		}
	}
	for _, remote := range []string{"play.example.net:19132", "192.0.2.10:19132", "[2001:db8::1]:19132", ""} {
		if IsLoopbackAddr(remote) {
			t.Fatalf("IsLoopbackAddr(%q) = true, want false", remote)
		}
	}
}

func TestUDPEncodeDecodeRoundTrip(t *testing.T) {
	cases := []struct {
		name    string
		host    string
		port    uint16
		payload []byte
	}{
		{"ipv4", "203.0.113.42", 19132, []byte("raknet-ping-v4")},
		{"ipv6", "2001:db8::42", 19133, []byte("raknet-ping-v6")},
		{"domain", "play.example.test", 19132, []byte("raknet-ping-domain")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := EncodeUDPDatagram(tc.host, tc.port, tc.payload)
			if err != nil {
				t.Fatalf("EncodeUDPDatagram: %v", err)
			}
			addr, host, port, payload, err := DecodeUDPDatagram(encoded)
			if err != nil {
				t.Fatalf("DecodeUDPDatagram: %v", err)
			}
			if host != tc.host || port != tc.port {
				t.Fatalf("decoded target = %s:%d, want %s:%d", host, port, tc.host, tc.port)
			}
			if !bytes.Equal(payload, tc.payload) {
				t.Fatalf("decoded payload = %q, want %q", payload, tc.payload)
			}
			if tc.name != "domain" && (addr == nil || addr.Port != int(tc.port)) {
				t.Fatalf("expected non-nil UDPAddr, got %v", addr)
			}
		})
	}

	// Fragmented packet (FRAG != 0) must be rejected.
	frag, err := EncodeUDPDatagram("203.0.113.1", 19132, []byte("frag"))
	if err != nil {
		t.Fatal(err)
	}
	frag[2] = 0x01
	if _, _, _, _, err := DecodeUDPDatagram(frag); !errors.Is(err, ErrFragmentedPacket) {
		t.Fatalf("DecodeUDPDatagram(frag) err = %v, want ErrFragmentedPacket", err)
	}

	// Truncated packet must fail cleanly.
	if _, _, _, _, err := DecodeUDPDatagram([]byte{0x00, 0x00, 0x00}); err == nil {
		t.Fatal("DecodeUDPDatagram(short) succeeded, want error")
	}
}

type mockSocks5 struct {
	t           *testing.T
	listener    net.Listener
	udpRelay    *net.UDPConn
	requireUser string
	requirePass string
	rejectUDP   bool
}

func startMockSocks5(t *testing.T, user, pass string, rejectUDP bool) (*mockSocks5, *Config) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5 tcp: %v", err)
	}
	udpRelay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = ln.Close()
		t.Fatalf("listen mock socks5 udp: %v", err)
	}
	m := &mockSocks5{
		t:           t,
		listener:    ln,
		udpRelay:    udpRelay,
		requireUser: user,
		requirePass: pass,
		rejectUDP:   rejectUDP,
	}
	go m.serveTCP()
	go m.serveUDPRelay()
	t.Cleanup(func() {
		_ = ln.Close()
		_ = udpRelay.Close()
	})
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return m, &Config{
		Host:     "127.0.0.1",
		Port:     uint16(tcpAddr.Port),
		Username: user,
		Password: pass,
	}
}

func (m *mockSocks5) serveTCP() {
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			return
		}
		go m.handleClient(conn)
	}
}

func (m *mockSocks5) handleClient(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if m.requireUser != "" {
		hasUserPass := false
		for _, method := range methods {
			if method == authUserPass {
				hasUserPass = true
			}
		}
		if !hasUserPass {
			_, _ = conn.Write([]byte{version5, authNoAccept})
			return
		}
		_, _ = conn.Write([]byte{version5, authUserPass})
		var verLen [2]byte
		if _, err := io.ReadFull(conn, verLen[:]); err != nil {
			return
		}
		u := make([]byte, verLen[1])
		if _, err := io.ReadFull(conn, u); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(conn, pLen[:]); err != nil {
			return
		}
		p := make([]byte, pLen[0])
		if _, err := io.ReadFull(conn, p); err != nil {
			return
		}
		if string(u) != m.requireUser || string(p) != m.requirePass {
			_, _ = conn.Write([]byte{userPassVer, 0x01})
			return
		}
		_, _ = conn.Write([]byte{userPassVer, 0x00})
	} else {
		_, _ = conn.Write([]byte{version5, authNoAuth})
	}

	var req [4]byte
	if _, err := io.ReadFull(conn, req[:]); err != nil {
		return
	}
	switch req[3] {
	case atypIPv4:
		var skip [6]byte
		_, _ = io.ReadFull(conn, skip[:])
	case atypIPv6:
		var skip [18]byte
		_, _ = io.ReadFull(conn, skip[:])
	case atypDomain:
		var l [1]byte
		_, _ = io.ReadFull(conn, l[:])
		skip := make([]byte, int(l[0])+2)
		_, _ = io.ReadFull(conn, skip)
	}

	switch req[1] {
	case cmdUDPAssoc:
		if m.rejectUDP {
			_, _ = conn.Write([]byte{version5, 0x07, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
			return
		}
		relayAddr := m.udpRelay.LocalAddr().(*net.UDPAddr)
		reply := []byte{version5, replySucceeded, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(reply[8:10], uint16(relayAddr.Port))
		_, _ = conn.Write(reply)
		_, _ = io.Copy(io.Discard, conn)
	case cmdConnect:
		_, _ = conn.Write([]byte{version5, replySucceeded, 0x00, atypIPv4, 127, 0, 0, 1, 0, 0})
		_, _ = io.Copy(conn, conn)
	}
}

func (m *mockSocks5) serveUDPRelay() {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := m.udpRelay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		_, host, port, payload, err := DecodeUDPDatagram(buf[:n])
		if err != nil {
			continue
		}
		// Echo payload back wrapped in a SOCKS5 UDP header as if returned by host:port.
		replyPayload := append([]byte("echo:"), payload...)
		wrapped, err := EncodeUDPDatagram(host, port, replyPayload)
		if err != nil {
			continue
		}
		_, _ = m.udpRelay.WriteToUDP(wrapped, clientAddr)
	}
}

func TestMockSocks5UDPAssociateAndAuth(t *testing.T) {
	_, cfg := startMockSocks5(t, "user1", "pass1", false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Auth success + UDP ASSOCIATE round-trip via PacketConn.
	pc, err := DialPacketConn(ctx, cfg)
	if err != nil {
		t.Fatalf("DialPacketConn: %v", err)
	}
	defer func() { _ = pc.Close() }()

	target := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 9), Port: 19132}
	if _, err := pc.WriteTo([]byte("hello-raknet"), target); err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	buf := make([]byte, 128)
	n, from, err := pc.ReadFrom(buf)
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "echo:hello-raknet" {
		t.Fatalf("ReadFrom payload = %q, want echo:hello-raknet", string(buf[:n]))
	}
	if from.String() != target.String() {
		t.Fatalf("ReadFrom addr = %s, want %s", from.String(), target.String())
	}

	// Wrong password must return ErrAuthFailed.
	badCfg := *cfg
	badCfg.Password = "wrong"
	if _, err := DialPacketConn(ctx, &badCfg); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("DialPacketConn(bad pass) err = %v, want ErrAuthFailed", err)
	}
}

func TestMockSocks5UDPNotSupported(t *testing.T) {
	_, cfg := startMockSocks5(t, "", "", true)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if _, err := DialPacketConn(ctx, cfg); !errors.Is(err, ErrUDPNotSupported) {
		t.Fatalf("DialPacketConn(rejectUDP) err = %v, want ErrUDPNotSupported", err)
	}
}

func TestMockSocks5TCPConnect(t *testing.T) {
	_, cfg := startMockSocks5(t, "u", "p", false)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	dialer := &TCPDialer{Config: cfg}
	conn, err := dialer.DialContext(ctx, "tcp", "203.0.113.5:443")
	if err != nil {
		t.Fatalf("TCPDialer.DialContext: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	var got [4]byte
	if _, err := io.ReadFull(conn, got[:]); err != nil {
		t.Fatal(err)
	}
	if string(got[:]) != "ping" {
		t.Fatalf("echo = %q, want ping", string(got[:]))
	}
}
