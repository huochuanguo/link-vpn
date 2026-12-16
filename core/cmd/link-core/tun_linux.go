package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

const interfaceName = "linkvpn0"

// linuxTun adapts the /dev/net/tun file to TunDevice.
type linuxTun struct {
	*os.File
}

func (t linuxTun) Name() string { return interfaceName }

func openTun(address net.IP) (TunDevice, error) {
	if _, err := net.InterfaceByName(interfaceName); err == nil {
		return nil, errors.New("interface already exists")
	}
	file, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			file.Close()
		}
	}()
	req, err := unix.NewIfreq(interfaceName)
	if err != nil {
		return nil, err
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err = unix.IoctlIfreq(int(file.Fd()), unix.TUNSETIFF, req); err != nil {
		return nil, err
	}
	if err = ip("address", "add", address.String()+"/32", "dev", interfaceName); err != nil {
		return nil, err
	}
	if err = ip("link", "set", "dev", interfaceName, "mtu", "1400", "up"); err != nil {
		return nil, err
	}
	ok = true
	return linuxTun{file}, nil
}

func ip(args ...string) error {
	command := exec.Command("/usr/sbin/ip", args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	// Never forward child output to the GUI; report explicit stage codes instead.
	return command.Run()
}

func dropCapabilities() error {
	// Linux credentials are per OS thread. The pure-Go runtime must coordinate
	// every existing thread and thread creation; a single-thread capset is unsafe.
	if _, _, err := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0, 0); err != 0 {
		return err
	}
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	if _, _, err := syscall.AllThreadsSyscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data[0])), 0); err != 0 {
		return err
	}
	return nil
}

// platformGuard refuses to run the data plane with full root credentials;
// the systemd/polkit paths start the core under a dynamic unprivileged user.
func platformGuard() error {
	if os.Geteuid() == 0 {
		return errors.New("refusing to run VPN data plane as root")
	}
	return nil
}

// finishPrivilegeSetup releases the network-management capabilities that were
// only needed to create the TUN device and install routes.
func finishPrivilegeSetup() error {
	return dropCapabilities()
}

func securityFields() map[string]any {
	return map[string]any{"capabilities": "dropped", "uid": os.Geteuid()}
}

// newRoutes installs resource routes through /usr/sbin/ip. Removal is a
// no-op: closing the TUN file descriptor destroys the interface and the
// kernel flushes its routes, which is the mechanism existing releases rely on.
func newRoutes(_ TunDevice) (*routeManager, error) {
	return newRouteManager(
		func(cidr string) error { return ip("route", "add", cidr, "dev", interfaceName) },
		func(string) error { return nil },
	), nil
}
