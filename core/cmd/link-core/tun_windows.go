package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const interfaceName = "Link VPN"

// Fixed adapter identity: reconnects and upgrades resolve the same adapter,
// and the value never collides with other wintun users on the machine.
const adapterGUID = "{C32F2DB8-3E82-4869-B362-37F3CF38DB33}"

// windowsServiceContext is set only by the --windows-service entry point.
// os.Geteuid() always returns -1 on Windows, so the platform guard checks
// this flag instead: the data plane must never run in an uncontrolled process.
var windowsServiceContext bool

// winTun wraps a wintun adapter. Read and Write are each called from a single
// goroutine, but the mutexes keep Close from racing an in-flight operation.
type winTun struct {
	dev     tun.Device
	luid    uint64
	readMu  sync.Mutex
	writeMu sync.Mutex
}

func openTun(address net.IP) (TunDevice, error) {
	if _, err := net.InterfaceByName(interfaceName); err == nil {
		return nil, errors.New("interface already exists")
	}
	guid, err := windows.GUIDFromString(adapterGUID)
	if err != nil {
		return nil, err
	}
	device, err := tun.CreateTUNWithRequestedGUID(interfaceName, &guid, tunMTU)
	if err != nil {
		return nil, err
	}
	native, ok := device.(*tun.NativeTun)
	if !ok {
		device.Close()
		return nil, errors.New("unexpected tunnel device")
	}
	prefix, err := netip.ParsePrefix(address.String() + "/32")
	if err != nil {
		device.Close()
		return nil, err
	}
	// Unlike upstream's log-and-continue, a failed address assignment is fatal:
	// the caller reports interface_failed and the adapter is removed.
	if err := winipcfg.LUID(native.LUID()).SetIPAddresses([]netip.Prefix{prefix}); err != nil {
		device.Close()
		return nil, err
	}
	setAdapterMTU()
	return &winTun{dev: device, luid: native.LUID()}, nil
}

// setAdapterMTU best-effort matches the Linux interface MTU. Failure changes
// fragmentation preference only, never tunnel connectivity, so it is not fatal.
func setAdapterMTU() {
	systemDirectory, err := windows.GetSystemDirectory()
	if err != nil {
		return
	}
	command := exec.Command(filepath.Join(systemDirectory, "netsh.exe"),
		"interface", "ipv4", "set", "subinterface", interfaceName, fmt.Sprintf("mtu=%d", tunMTU))
	// Never forward child output to the GUI.
	_ = command.Run()
}

func (t *winTun) Read(p []byte) (int, error) {
	t.readMu.Lock()
	defer t.readMu.Unlock()
	sizes := []int{len(p)}
	if _, err := t.dev.Read([][]byte{p}, sizes, 0); err != nil {
		return 0, err
	}
	return sizes[0], nil
}

func (t *winTun) Write(p []byte) (int, error) {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	if _, err := t.dev.Write([][]byte{p}, 0); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (t *winTun) Close() error { return t.dev.Close() }

func (t *winTun) Name() string { return interfaceName }

func platformGuard() error {
	if !windowsServiceContext {
		return errors.New("the data plane requires the Windows service context")
	}
	return nil
}

// finishPrivilegeSetup is the Windows counterpart of the Linux capability
// drop. Windows tokens are process-wide and cannot be partially revoked, so
// the barrier is structural: after TUN, addresses and routes are configured,
// the forwarding loop performs no further network-configuration operations.
func finishPrivilegeSetup() error { return nil }

func securityFields() map[string]any {
	return map[string]any{"capabilities": "service"}
}

func newRoutes(device TunDevice) (*routeManager, error) {
	tunnel, ok := device.(*winTun)
	if !ok {
		return nil, errors.New("unexpected tunnel device")
	}
	luid := winipcfg.LUID(tunnel.luid)
	return newWindowsRouteManager(luid.AddRoute, luid.DeleteRoute), nil
}

func newWindowsRouteManager(add func(netip.Prefix, netip.Addr, uint32) error, remove func(netip.Prefix, netip.Addr) error) *routeManager {
	direct := netip.IPv4Unspecified()
	return newRouteManager(
		func(cidr string) error {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() || prefix.Addr().IsUnspecified() {
				return fmt.Errorf("invalid IPv4 resource route: %s", cidr)
			}
			// Windows 会把直连子网的末地址当成广播地址。仅将首地址设为直连，
			// 再用它作为整个授权前缀的下一跳，不引入范围外的地址。
			base := prefix.Addr()
			host := netip.PrefixFrom(base, 32)
			if err := add(host, direct, 1); err != nil || prefix == host {
				return err
			}
			if err := add(prefix, base, 1); err != nil {
				return errors.Join(err, remove(host, direct))
			}
			return nil
		},
		func(cidr string) error {
			// 只会收到已成功安装的前缀。先移除依赖项，再清理直连主机路由。
			prefix := netip.MustParsePrefix(cidr)
			base := prefix.Addr()
			var err error
			if prefix.Bits() != 32 {
				err = remove(prefix, base)
			}
			return errors.Join(err, remove(netip.PrefixFrom(base, 32), direct))
		},
	)
}
