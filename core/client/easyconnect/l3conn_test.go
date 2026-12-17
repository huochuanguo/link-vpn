package easyconnect

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type gatewayStream struct {
	net.Conn
	peer *net.TCPAddr
}

func (s gatewayStream) RemoteAddr() net.Addr { return s.peer }

func TestL3GatewayIPUsesConnectedPeer(t *testing.T) {
	stream, peer := net.Pipe()
	defer peer.Close()
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.23"), Port: 443}
	conn := &L3Conn{recvConn: gatewayStream{stream, addr}}
	if !conn.GatewayIP().Equal(addr.IP) {
		t.Fatal("wrong gateway peer")
	}
	if err := conn.Close(); err != nil || conn.GatewayIP() != nil {
		t.Fatal("closed connection returned a cached peer")
	}
}

func TestL3ConnCloseAfterFailedReopen(t *testing.T) {
	for _, direction := range []string{"receive", "send"} {
		t.Run(direction, func(t *testing.T) {
			stream, peer := net.Pipe()
			defer stream.Close()
			peer.Close()
			// A closed stream triggers a new handshake; this client has no
			// token, so reopening returns a nil TLS connection and an error.
			conn := &L3Conn{easyConnectClient: &Client{}, sendConn: stream, recvConn: stream}
			var err error
			if direction == "receive" {
				_, err = conn.Read(make([]byte, 20))
			} else {
				_, err = conn.Write(make([]byte, 20))
			}
			if err == nil {
				t.Fatal("expected the data channel to report a reconnect error")
			}
			if err := conn.Close(); err != nil {
				t.Fatalf("closing after a reconnect error: %v", err)
			}
		})
	}
}

type notifyingReadConn struct {
	net.Conn
	reading chan struct{}
}

func (c notifyingReadConn) Read(p []byte) (int, error) {
	close(c.reading)
	return c.Conn.Read(p)
}

func TestL3ConnCloseUnblocksRead(t *testing.T) {
	stream, peer := net.Pipe()
	defer peer.Close()
	defer stream.Close()
	reading := make(chan struct{})
	conn := &L3Conn{recvConn: notifyingReadConn{stream, reading}}
	done := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 20))
		done <- err
	}()
	select {
	case <-reading:
	case <-time.After(time.Second):
		t.Fatal("data reader did not start")
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Read returned %v after Close", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not unblock the data reader")
	}
}
