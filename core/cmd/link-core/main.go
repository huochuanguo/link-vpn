// Link VPN: Ubuntu client; see THIRD_PARTY_NOTICES.md for source attribution.
package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	ec "github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/internal/certpin"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"golang.org/x/sys/unix"
)

const interfaceName = "linkvpn0"

var outputMu sync.Mutex

type Request struct {
	Server      string `json:"server"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Fingerprint string `json:"fingerprint"`
	AllowLegacy bool   `json:"allow_legacy"`
}

// This client preserves the default route and rejects VPN routes that
// cover gateway IPs. Its underlay therefore needs no privileged device binding.
type directUnderlay struct {
	net.Dialer
	server    string
	addresses []net.IP
}

func (d *directUnderlay) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if address != d.server || len(d.addresses) == 0 {
		return d.Dialer.DialContext(ctx, network, address)
	}
	_, port, _ := net.SplitHostPort(address)
	var last error
	for _, ip := range d.addresses {
		connection, err := d.Dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return connection, nil
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

func (*directUnderlay) ExcludeIP(net.IP) {}

func newProtocolClient(options ec.Options, addresses ...net.IP) *ec.Client {
	options.UnderlayDialer = &directUnderlay{Dialer: net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}, server: options.Server, addresses: addresses}
	return ec.NewClient(options)
}

func normalizeServer(value string) (string, error) {
	if len(value) > 320 || strings.TrimSpace(value) != value {
		return "", errors.New("invalid server")
	}
	host, port, err := net.SplitHostPort(value)
	if err != nil || host == "" {
		return "", errors.New("server must include host and port")
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != port {
		return "", errors.New("invalid port")
	}
	if addr := net.ParseIP(host); addr != nil {
		host = addr.String()
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
		if len(host) > 253 {
			return "", errors.New("invalid host")
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return "", errors.New("invalid host")
			}
			for _, ch := range label {
				if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
					return "", errors.New("invalid host")
				}
			}
		}
	}
	return net.JoinHostPort(host, port), nil
}

func emit(event string, fields map[string]any) {
	if serviceMode && event == "traffic" {
		return
	}
	if fields == nil {
		fields = map[string]any{}
	}
	fields["event"] = event
	outputMu.Lock()
	defer outputMu.Unlock()
	if serviceMode {
		if event == "connected" {
			notifySystemd("READY=1\nSTATUS=VPN connected")
		}
		if event == "error" && permanentServiceError(fields["code"]) {
			serviceExitCode = 78
		}
	}
	_ = json.NewEncoder(os.Stdout).Encode(fields)
}

func readRequest(reader *bufio.Reader) (Request, error) {
	var request Request
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return request, errors.New("invalid request")
	}
	if len(line) > 12000 {
		return request, errors.New("request too large")
	}
	decoder := json.NewDecoder(strings.NewReader(string(line)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return request, errors.New("invalid request")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return request, errors.New("trailing request data")
	}
	request.Server, err = normalizeServer(request.Server)
	if err != nil {
		return request, err
	}
	if request.Username == "" || len(request.Username) > 256 || request.Password == "" || len(request.Password) > 4096 {
		return request, errors.New("credentials required")
	}
	if _, err := certpin.Verifier(request.Fingerprint); err != nil {
		return request, err
	}
	return request, nil
}

func probe(gateway string) error {
	var err error
	gateway, err = normalizeServer(gateway)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	// This discovery probe returns an observation, never a trust decision, and sends no credentials.
	dialer := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
	conn, err := dialer.DialContext(ctx, "tcp", gateway)
	if err != nil {
		return err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	cert := state.PeerCertificates[0]
	sum := sha256.Sum256(cert.Raw)
	fingerprint := hex.EncodeToString(sum[:])
	verify, err := certpin.Verifier(fingerprint)
	if err != nil {
		return err
	}
	c := newProtocolClient(ec.Options{Server: gateway, VerifyPeerCertificate: verify, ModernTunnel: true})
	defer c.Close()
	version, cipher, modernErr := c.ProbeTransport()
	legacy := false
	if modernErr != nil {
		old := newProtocolClient(ec.Options{Server: gateway, VerifyPeerCertificate: verify})
		defer old.Close()
		version, cipher, err = old.ProbeTransport()
		if err != nil {
			return errors.New("neither modern nor legacy tunnel handshake succeeded")
		}
		legacy = true
	}
	emit("certificate", map[string]any{"host": gateway, "fingerprint": fingerprint, "subject": cert.Subject.String(), "issuer": cert.Issuer.String(), "expires": cert.NotAfter.UTC().Format(time.RFC3339), "legacy_required": legacy, "tls_version": version, "cipher": cipher, "trusted": false})
	return nil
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

func ip(args ...string) error {
	command := exec.Command("/usr/sbin/ip", args...)
	command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	// Never forward child output to the GUI; report explicit stage codes instead.
	return command.Run()
}

func newTun(address net.IP) (*os.File, error) {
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
	return file, nil
}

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

// Keep diagnostics useful without forwarding raw TLS or protocol errors,
// which can contain server details or session data.
func dataFailureReason(err error) string {
	switch {
	case errors.Is(err, ec.ErrSangforShutdown):
		return "session_ended"
	case errors.Is(err, ec.ErrSangforReconnectLater):
		return "reconnect_later"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "stream_ended"
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return "timeout"
	}
	return "io_failed"
}

func run(reader *bufio.Reader) error {
	req, err := readRequest(reader)
	if err != nil {
		emit("error", map[string]any{"code": "invalid_request"})
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	return runRequest(ctx, req, reader, nil)
}

func runRequest(parent context.Context, req Request, reader *bufio.Reader, onConnected func()) error {
	if os.Geteuid() == 0 {
		emit("error", map[string]any{"code": "isolation_failed"})
		return errors.New("refusing to run VPN data plane as root")
	}
	if _, err := net.InterfaceByName(interfaceName); err == nil {
		emit("error", map[string]any{"code": "interface_in_use"})
		return errors.New("another VPN connection is already active")
	}
	verify, err := certpin.Verifier(req.Fingerprint)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	if reader != nil {
		go func() {
			for {
				line, err := reader.ReadSlice('\n')
				if err != nil {
					cancel()
					return
				}
				if len(line) < 1000 && strings.Contains(string(line), "disconnect") {
					cancel()
					return
				}
			}
		}()
	}
	gateway := req.Server
	host, _, _ := net.SplitHostPort(gateway)
	resolveContext, stopResolve := context.WithTimeout(ctx, 10*time.Second)
	resolved, err := net.DefaultResolver.LookupIPAddr(resolveContext, host)
	stopResolve()
	if err != nil || len(resolved) == 0 {
		emit("error", map[string]any{"code": "resolve_failed"})
		return errors.New("server resolution failed")
	}
	protected := make([]net.IP, 0, len(resolved))
	for _, address := range resolved {
		protected = append(protected, address.IP)
	}
	emit("status", map[string]any{"state": "verifying"})
	modern := true
	transport := newProtocolClient(ec.Options{Server: gateway, VerifyPeerCertificate: verify, ModernTunnel: true}, protected...)
	stopProbe := context.AfterFunc(ctx, transport.Close)
	_, _, err = transport.ProbeTransport()
	stopProbe()
	transport.Close()
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		code := ""
		if strings.Contains(err.Error(), "certificate pin mismatch") {
			code = "certificate_changed"
		}
		if strings.Contains(err.Error(), "validity period") {
			code = "certificate_expired"
		}
		if code != "" {
			emit("error", map[string]any{"code": code})
			return err
		}
		old := newProtocolClient(ec.Options{Server: gateway, VerifyPeerCertificate: verify}, protected...)
		stopLegacyProbe := context.AfterFunc(ctx, old.Close)
		_, _, legacyErr := old.ProbeTransport()
		stopLegacyProbe()
		old.Close()
		if ctx.Err() != nil {
			return nil
		}
		if legacyErr != nil {
			code := "probe_failed"
			if strings.Contains(legacyErr.Error(), "certificate pin mismatch") {
				code = "certificate_changed"
			}
			if strings.Contains(legacyErr.Error(), "validity period") {
				code = "certificate_expired"
			}
			emit("error", map[string]any{"code": code})
			return legacyErr
		}
		if !req.AllowLegacy {
			emit("error", map[string]any{"code": "legacy_confirmation_required"})
			return errors.New("legacy transport requires explicit consent")
		}
		modern = false
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	c := newProtocolClient(ec.Options{Server: gateway, VerifyPeerCertificate: verify, ModernTunnel: modern, NonInteractive: true, Auth: ec.AuthOptions{Username: req.Username, Password: req.Password}, Resources: ec.ResourceOptions{Fetch: true, IncludeDomains: false}}, protected...)
	req.Password = ""
	defer c.Close()
	go func() { <-ctx.Done(); c.Close() }()
	emit("status", map[string]any{"state": "authenticating"})
	if err = c.Setup(); err != nil {
		if ctx.Err() != nil {
			return nil
		}
		code := "authentication_failed"
		if strings.Contains(err.Error(), "certificate pin mismatch") {
			code = "certificate_changed"
		}
		if strings.Contains(err.Error(), "validity period") {
			code = "certificate_expired"
		}
		emit("error", map[string]any{"code": code})
		return err
	}
	address, err := c.IP()
	if err != nil {
		return err
	}
	resources, err := c.IPResources()
	if err != nil || len(resources) == 0 {
		emit("error", map[string]any{"code": "no_routes"})
		return errors.New("no authorized IPv4 resources")
	}
	resourceIndex := ipresource.New(resources)
	prefixes, err := c.IPSet()
	if err != nil {
		return err
	}
	conn, err := c.NewL3Conn()
	if err != nil {
		emit("error", map[string]any{"code": "tunnel_failed"})
		return err
	}
	defer conn.Close()
	tun, err := newTun(address)
	if err != nil {
		emit("error", map[string]any{"code": "interface_failed"})
		return err
	}
	defer tun.Close()
	addresses, _ := net.InterfaceAddrs()
	for _, addr := range addresses {
		if n, ok := addr.(*net.IPNet); ok {
			protected = append(protected, n.IP)
		}
	}
	count, skipped := 0, 0
	for _, prefix := range prefixes.Prefixes() {
		cidr := prefix.String()
		if !routeAllowed(cidr, protected) {
			skipped++
			continue
		}
		if err := ip("route", "add", cidr, "dev", interfaceName); err != nil {
			skipped++
			continue
		}
		count++
	}
	if count == 0 {
		emit("error", map[string]any{"code": "no_routes"})
		return errors.New("no routes installed")
	}
	if err := dropCapabilities(); err != nil {
		emit("error", map[string]any{"code": "privilege_drop_failed"})
		return err
	}
	dns, _ := c.DNSServer()
	icmpRules := resourceIndex.ICMPRuleCount()
	if onConnected != nil {
		onConnected()
	}
	emit("connected", map[string]any{"address": address.String(), "routes": count, "skipped_routes": skipped, "interface": interfaceName, "legacy": !modern, "dns_available": dns != "", "capabilities": "dropped", "uid": os.Geteuid(), "icmp_rules": icmpRules, "legacy_ping_compat": !modern && icmpRules == 0})
	var sent, received, filtered atomic.Uint64
	type dataFailure struct{ stage, reason string }
	failures := make(chan dataFailure, 2)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, err := tun.Read(buffer)
			if err != nil {
				failures <- dataFailure{"interface_read", dataFailureReason(err)}
				return
			}
			forwarded, err := sendIPv4Packet(conn, buffer[:n], address, resourceIndex, !modern)
			if err != nil {
				failures <- dataFailure{"vpn_send", dataFailureReason(err)}
				return
			}
			if forwarded {
				sent.Add(uint64(n))
			} else {
				filtered.Add(1)
			}
		}
	}()
	go func() {
		source := bufio.NewReaderSize(conn, 65535)
		for {
			header := make([]byte, 20)
			if _, err := io.ReadFull(source, header); err != nil {
				failures <- dataFailure{"vpn_receive", dataFailureReason(err)}
				return
			}
			length := int(binary.BigEndian.Uint16(header[2:4]))
			if header[0]>>4 != 4 || length < 20 || length < int(header[0]&15)*4 {
				failures <- dataFailure{"vpn_receive", "invalid_packet"}
				return
			}
			packet := make([]byte, length)
			copy(packet, header)
			if _, err := io.ReadFull(source, packet[20:]); err != nil {
				failures <- dataFailure{"vpn_receive", dataFailureReason(err)}
				return
			}
			if _, err := tun.Write(packet); err != nil {
				failures <- dataFailure{"interface_write", dataFailureReason(err)}
				return
			}
			received.Add(uint64(length))
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case failure := <-failures:
			if ctx.Err() != nil {
				return nil
			}
			emit("error", map[string]any{"code": "connection_lost", "stage": failure.stage, "reason": failure.reason, "filtered_packets": filtered.Load()})
			return errors.New("connection lost")
		case <-ticker.C:
			emit("traffic", map[string]any{"sent": sent.Load(), "received": received.Load(), "filtered_packets": filtered.Load()})
		}
	}
}

func main() {
	// Upstream logs include session tokens. This entry point deliberately discards them.
	stdlog.SetOutput(io.Discard)
	defer func() {
		if recover() != nil {
			emit("error", map[string]any{"code": "internal_error"})
			os.Exit(1)
		}
	}()
	if len(os.Args) == 2 && os.Args[1] == "--service" {
		os.Exit(serviceMain())
	}
	if len(os.Args) == 3 && os.Args[1] == "--probe" {
		if err := probe(os.Args[2]); err != nil {
			emit("error", map[string]any{"code": "probe_failed"})
		}
		return
	}
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: link-core [--probe host:port | --service]")
		os.Exit(2)
	}
	emit("ready", nil)
	err := run(bufio.NewReaderSize(os.Stdin, 16384))
	if err != nil {
		emit("stopped", map[string]any{"ok": false})
		os.Exit(1)
	} else {
		emit("stopped", map[string]any{"ok": true})
	}
}
