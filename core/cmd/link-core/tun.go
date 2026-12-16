package main

import (
	"errors"
	"io"
	"net"
)

// tunMTU matches the Linux interface MTU so both platforms segment TCP to the
// same size through the tunnel.
const tunMTU = 1400

// TunDevice abstracts the tunnel byte stream: the /dev/net/tun file on Linux,
// a wintun adapter on Windows. Packets carry raw IPv4 without extra headers.
type TunDevice interface {
	io.ReadWriteCloser
	Name() string
}

// routeAllowed rejects routes that would replace the default route, capture
// the gateway or a local address, or cover loopback/multicast space.
func routeAllowed(cidr string, protected []net.IP) bool {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return false
	}
	ones, bits := network.Mask.Size()
	if bits != 32 || ones == 0 {
		return false
	}
	for _, addr := range protected {
		if network.Contains(addr) {
			return false
		}
	}
	if network.Contains(net.ParseIP("127.0.0.1")) || network.IP.IsLoopback() || network.IP.IsMulticast() || network.Contains(net.ParseIP("224.0.0.0")) || network.IP.IsUnspecified() {
		return false
	}
	return true
}

// routeManager tracks installed routes so every exit path can remove them.
// add and remove are injected per platform; tests substitute recording stubs.
type routeManager struct {
	add    func(cidr string) error
	remove func(cidr string) error
	added  []string
}

func newRouteManager(add, remove func(cidr string) error) *routeManager {
	return &routeManager{add: add, remove: remove}
}

// track installs one route and records its removal command on success.
func (r *routeManager) track(cidr string) error {
	if err := r.add(cidr); err != nil {
		return err
	}
	r.added = append(r.added, cidr)
	return nil
}

// removeAll deletes tracked routes in reverse order. It runs before the
// tunnel device closes, while the routes still exist.
func (r *routeManager) removeAll() error {
	var errs []error
	for i := len(r.added) - 1; i >= 0; i-- {
		if err := r.remove(r.added[i]); err != nil {
			errs = append(errs, err)
		}
	}
	r.added = nil
	return errors.Join(errs...)
}
