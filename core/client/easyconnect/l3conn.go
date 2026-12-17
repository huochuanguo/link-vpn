package easyconnect

import (
	"io"
	"net"
	"sync"

	"github.com/mythologyli/zju-connect/log"
	"github.com/refraction-networking/utls"
)

const maxL3Reopens = 5

type L3Conn struct {
	easyConnectClient *Client

	// I/O is serialized per direction. The separate state lock allows Close
	// to interrupt a blocked read or write without waiting for its I/O lock.
	stateMu sync.Mutex
	closed  bool

	sendConn    io.ReadWriteCloser
	sendLock    sync.Mutex
	sendReopens int

	recvConn    io.ReadWriteCloser
	recvLock    sync.Mutex
	recvReopens int
}

// GatewayIP 返回已建立的接收隧道对端，避免把多地址解析中未实际连通的 IP 写入缓存。
func (c *L3Conn) GatewayIP() net.IP {
	stream, ok := c.stream(&c.recvConn).(interface{ RemoteAddr() net.Addr })
	if !ok {
		return nil
	}
	peer, ok := stream.RemoteAddr().(*net.TCPAddr)
	if !ok || peer.Zone != "" {
		return nil
	}
	return append(net.IP(nil), peer.IP...)
}

func (c *L3Conn) stream(slot *io.ReadWriteCloser) io.ReadWriteCloser {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return *slot
}

func (c *L3Conn) reopen(slot *io.ReadWriteCloser, open func() (*tls.UConn, error)) (io.ReadWriteCloser, error) {
	c.stateMu.Lock()
	if c.closed {
		c.stateMu.Unlock()
		return nil, net.ErrClosed
	}
	old := *slot
	*slot = nil
	c.stateMu.Unlock()
	_ = old.Close()

	next, err := open()
	if err != nil {
		// A nil *tls.UConn assigned to an interface would still compare
		// non-nil and panic when Close invokes a method on it.
		return nil, err
	}
	c.stateMu.Lock()
	if c.closed {
		c.stateMu.Unlock()
		_ = next.Close()
		return nil, net.ErrClosed
	}
	*slot = next
	c.stateMu.Unlock()
	return next, nil
}

func (c *L3Conn) Read(p []byte) (int, error) {
	c.recvLock.Lock()
	defer c.recvLock.Unlock()
	stream := c.stream(&c.recvConn)
	if stream == nil {
		return 0, net.ErrClosed
	}
	for {
		n, err := stream.Read(p)
		if err == nil || n != 0 || c.recvReopens >= maxL3Reopens {
			return n, err
		}
		log.Printf("Error occurred while receiving, retrying: %v", err)
		c.recvReopens++
		stream, err = c.reopen(&c.recvConn, c.easyConnectClient.RecvConn)
		if err != nil {
			return 0, err
		}
	}
}

func (c *L3Conn) Write(p []byte) (int, error) {
	c.sendLock.Lock()
	defer c.sendLock.Unlock()
	stream := c.stream(&c.sendConn)
	if stream == nil {
		return 0, net.ErrClosed
	}
	for {
		n, err := stream.Write(p)
		if err == nil || n != 0 || c.sendReopens >= maxL3Reopens {
			return n, err
		}
		log.Printf("Error occurred while sending, retrying: %v", err)
		c.sendReopens++
		stream, err = c.reopen(&c.sendConn, c.easyConnectClient.SendConn)
		if err != nil {
			return 0, err
		}
	}
}

func (c *L3Conn) Close() error {
	c.stateMu.Lock()
	c.closed = true
	send, recv := c.sendConn, c.recvConn
	c.sendConn, c.recvConn = nil, nil
	c.stateMu.Unlock()
	if send != nil {
		_ = send.Close()
	}
	if recv != nil {
		_ = recv.Close()
	}
	return nil
}

func (c *Client) NewL3Conn() (io.ReadWriteCloser, error) {
	send, err := c.SendConn()
	if err != nil {
		return nil, err
	}
	recv, err := c.RecvConn()
	if err != nil {
		_ = send.Close()
		return nil, err
	}
	return &L3Conn{easyConnectClient: c, sendConn: send, recvConn: recv}, nil
}
