package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	windowsServiceName    = "LinkVPN"
	windowsServiceDisplay = "Link VPN Service"
	// Displayed in the service control manager; the desktop client is the
	// intended controller.
	windowsServiceDescription = "承载 Link VPN 数据面，由 Link VPN 桌面客户端按需启动。"

	ipcPipeName = `\\.\pipe\Global\LinkVPN.Ipc.v1`
	maxIpcFrame = 16384
	// Pipe SD: squatting is prevented by the Global\ namespace itself — only
	// SYSTEM and administrators hold SeCreateGlobalPrivilege, so an ordinary
	// user cannot pre-create the service's pipe. The DACL keeps ordinary users
	// at connect/read/write and gives SYSTEM and administrators full control;
	// the protocol's TOFU binding rejects identities that arrive after the
	// first client, so the ACL only has to keep strangers off the object.
	pipeSddl = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0xE0120000;;;AU)"
	// Service DACL: ordinary users may query and start the service; only
	// administrators may stop, reconfigure or delete it. The granted mask is
	// READ_CONTROL | SYNCHRONIZE | QUERY_CONFIG | QUERY_STATUS | START |
	// INTERROGATE — no STOP, CHANGE_CONFIG or DELETE.
	serviceSddl = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x00120095;;;AU)"
)

var impersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// runPlatformServiceArgs recognizes the Windows service entry points.
func runPlatformServiceArgs(args []string) (int, bool) {
	if len(args) == 3 && args[1] == "--windows-service" {
		return runWindowsServiceCommand(args[2]), true
	}
	return 0, false
}

func runWindowsServiceCommand(command string) int {
	switch command {
	case "install":
		return installWindowsService()
	case "uninstall":
		return uninstallWindowsService()
	case "run":
		// The data plane may only run inside the SCM-managed service process.
		windowsServiceContext = true
		if err := svc.Run(windowsServiceName, &vpnService{}); err != nil {
			fmt.Fprintln(os.Stderr, "service run failed; start it through the service control manager:", err)
			return 1
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "usage: link-core --windows-service install|uninstall|run")
	return 2
}

func installWindowsService() int {
	executable, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "install failed:", err)
		return 1
	}
	path, err := filepath.Abs(executable)
	if err != nil {
		fmt.Fprintln(os.Stderr, "install failed:", err)
		return 1
	}
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CREATE_SERVICE)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot reach the service control manager; run as administrator:", err)
		return 1
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString(windowsServiceName)
	display, _ := windows.UTF16PtrFromString(windowsServiceDisplay)
	binaryPath, _ := windows.UTF16PtrFromString(`"` + path + `" --windows-service run`)
	handle, err := windows.CreateService(manager, name, display, windows.SERVICE_ALL_ACCESS,
		windows.SERVICE_WIN32_OWN_PROCESS, windows.SERVICE_DEMAND_START, windows.SERVICE_ERROR_NORMAL,
		binaryPath, nil, nil, nil, nil, nil)
	if err != nil {
		var errno windows.Errno
		if !errors.As(err, &errno) || errno != windows.ERROR_SERVICE_EXISTS {
			fmt.Fprintln(os.Stderr, "cannot create the service:", err)
			return 1
		}
		// Reinstalling over an existing entry: refresh the binary path and
		// startup policy, then reapply the security and recovery policy below.
		handle, err = windows.OpenService(manager, name, windows.SERVICE_ALL_ACCESS)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot open the existing service:", err)
			return 1
		}
		if err := windows.ChangeServiceConfig(handle, windows.SERVICE_NO_CHANGE, windows.SERVICE_DEMAND_START,
			windows.SERVICE_ERROR_NORMAL, binaryPath, nil, nil, nil, nil, nil, nil); err != nil {
			fmt.Fprintln(os.Stderr, "cannot update the service:", err)
			return 1
		}
	}
	if err := applyServicePolicy(handle); err != nil {
		fmt.Fprintln(os.Stderr, "cannot apply the service policy:", err)
		return 1
	}
	fmt.Printf("service %s installed\n", windowsServiceName)
	return 0
}

func applyServicePolicy(handle windows.Handle) error {
	description, _ := windows.UTF16PtrFromString(windowsServiceDescription)
	if err := windows.ChangeServiceConfig2(handle, windows.SERVICE_CONFIG_DESCRIPTION,
		(*byte)(unsafe.Pointer(&windows.SERVICE_DESCRIPTION{Description: description}))); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(serviceSddl)
	if err != nil {
		return err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return err
	}
	// Crash recovery only: a clean service exit is never restarted, and the
	// in-process retry loop owns reconnect backoff while the service lives.
	actions := [...]windows.SC_ACTION{
		{Type: windows.SC_ACTION_RESTART, Delay: 10_000},
		{Type: windows.SC_ACTION_RESTART, Delay: 30_000},
		{Type: windows.SC_ACTION_RESTART, Delay: 60_000},
	}
	failure := windows.SERVICE_FAILURE_ACTIONS{ResetPeriod: 86_400, ActionsCount: uint32(len(actions)), Actions: &actions[0]}
	return windows.ChangeServiceConfig2(handle, windows.SERVICE_CONFIG_FAILURE_ACTIONS,
		(*byte)(unsafe.Pointer(&failure)))
}

func uninstallWindowsService() int {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cannot reach the service control manager; run as administrator:", err)
		return 1
	}
	defer windows.CloseServiceHandle(manager)
	name, _ := windows.UTF16PtrFromString(windowsServiceName)
	handle, err := windows.OpenService(manager, name, windows.DELETE|windows.SERVICE_STOP|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		var errno windows.Errno
		if errors.As(err, &errno) && errno == windows.ERROR_SERVICE_DOES_NOT_EXIST {
			return 0
		}
		fmt.Fprintln(os.Stderr, "cannot open the service:", err)
		return 1
	}
	defer windows.CloseServiceHandle(handle)
	var status windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(handle, &status); err == nil && status.CurrentState != windows.SERVICE_STOPPED {
		_ = windows.ControlService(handle, windows.SERVICE_CONTROL_STOP, &status)
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if err := windows.QueryServiceStatus(handle, &status); err != nil || status.CurrentState == windows.SERVICE_STOPPED {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	if err := windows.DeleteService(handle); err != nil {
		var errno windows.Errno
		if !errors.As(err, &errno) || errno != windows.ERROR_SERVICE_MARKED_FOR_DELETE {
			fmt.Fprintln(os.Stderr, "cannot remove the service:", err)
			return 1
		}
	}
	fmt.Printf("service %s removed\n", windowsServiceName)
	return 0
}

// vpnService hosts the pipe server and the session hub for the lifetime of
// one SCM-managed process.
type vpnService struct{}

func (s *vpnService) Execute(args []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	hub := newServiceHub(ctx, func(ctx context.Context, req Request, onConnected func()) error {
		return runRequest(ctx, req, nil, nil, onConnected)
	})
	server := newIpcServer(ipcPipeName, hub)
	hub.setBroadcast(server.broadcast)
	// Every core event reaches the desktop client, traffic included: the GUI
	// is the only consumer and renders per-second counters.
	setEmitSink(hub.sink)
	serverDone := make(chan struct{})
	go func() {
		_ = server.serve(ctx)
		close(serverDone)
	}()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				// Let the tunnel unwind (routes removed, adapter closed) before
				// the process answers the stop control.
				hub.waitSessions()
				server.broadcast(errorIpcFrame("service_stopped"))
				server.close()
				select {
				case <-serverDone:
				case <-time.After(3 * time.Second):
					// A connection wedged between shutdown checks can outlive
					// the stop; the process exit reclaims it.
				}
				return true, 0
			}
		}
	}
}

// ipcEnvelope is the strict frame schema: unknown fields and trailing data
// are rejected exactly like the stdin protocol rejects them.
type ipcEnvelope struct {
	V       int      `json:"v"`
	Type    string   `json:"type"`
	Request *Request `json:"request,omitempty"`
}

func parseIpcFrame(data []byte) (*ipcEnvelope, error) {
	if len(data) == 0 || len(data) > maxIpcFrame {
		return nil, errors.New("frame size")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var envelope ipcEnvelope
	if err := decoder.Decode(&envelope); err != nil {
		return nil, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	if envelope.V != 1 {
		return nil, errors.New("version")
	}
	return &envelope, nil
}

func errorIpcFrame(code string) map[string]any {
	return map[string]any{"v": 1, "type": "error", "code": code}
}

// isOverlappedPending reports whether err is the ERROR_IO_PENDING signal that
// an overlapped ReadFile/WriteFile/ConnectNamedPipe returns while the operation
// is still queued.
func isOverlappedPending(err error) bool {
	var errno windows.Errno
	return errors.As(err, &errno) && errno == windows.ERROR_IO_PENDING
}

// ipcClient is one admitted pipe connection. Producers (the connection's own
// replies and the server-wide broadcast) queue frames under the client lock;
// the writer goroutine drains the queue with overlapped writes. A full queue
// drops the client rather than blocking the broadcaster. The OVERLAPPED
// structs are heap-allocated because the kernel references them for the
// lifetime of each pending IRP and Go's GC must not move or free them.
type ipcClient struct {
	handle     windows.Handle
	readEvent  windows.Handle
	writeEvent windows.Handle
	readOvl    *windows.Overlapped
	writeOvl   *windows.Overlapped
	mu         sync.Mutex
	closed     bool
	send       chan []byte
	wg         sync.WaitGroup
}

type ipcServer struct {
	name    string
	hub     *serviceHub
	sidFunc func(handle windows.Handle) (string, error)

	mu       sync.Mutex
	closed   bool
	boundSid string
	clients  map[*ipcClient]struct{}
	listen   windows.Handle
	sd       *windows.SECURITY_DESCRIPTOR
}

func newIpcServer(name string, hub *serviceHub) *ipcServer {
	sd, err := windows.SecurityDescriptorFromString(pipeSddl)
	if err != nil {
		sd = nil
	}
	return &ipcServer{name: name, hub: hub, sidFunc: pipeClientSid, clients: map[*ipcClient]struct{}{}, sd: sd}
}

// pipeClientSid impersonates the connected client and renders its token's
// user SID as a canonical string. Impersonation is how the server learns
// who is on the other end of the pipe; the SID never leaves memory.
func pipeClientSid(handle windows.Handle) (string, error) {
	if ret, _, _ := impersonateNamedPipeClient.Call(uintptr(handle)); ret == 0 {
		return "", errors.New("cannot impersonate the pipe client")
	}
	defer windows.RevertToSelf()
	thread, err := windows.GetCurrentThread()
	if err != nil {
		return "", err
	}
	var token windows.Token
	if err := windows.OpenThreadToken(thread, windows.TOKEN_QUERY, false, &token); err != nil {
		return "", err
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	var text *uint16
	if err := windows.ConvertSidToStringSid(user.User.Sid, &text); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(text)))
	return windows.UTF16PtrToString(text), nil
}

// serve owns the pipe name. The first instance is created with
// FILE_FLAG_FIRST_PIPE_INSTANCE so a squatting process cannot pre-empt the
// service while it starts.
func (s *ipcServer) serve(ctx context.Context) error {
	if s.sd == nil {
		return errors.New("cannot build the pipe security descriptor")
	}
	namePtr, err := windows.UTF16PtrFromString(s.name)
	if err != nil {
		return err
	}
	first := true
	for {
		if ctx.Err() != nil {
			return nil
		}
		flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
		if first {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
			first = false
		}
		attributes := windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: s.sd,
			InheritHandle:      0,
		}
		handle, err := windows.CreateNamedPipe(namePtr, flags,
			windows.PIPE_TYPE_MESSAGE|windows.PIPE_READMODE_MESSAGE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			windows.PIPE_UNLIMITED_INSTANCES, maxIpcFrame, maxIpcFrame, 0, &attributes)
		if err != nil {
			if ctx.Err() != nil || s.isClosed() {
				return nil
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			windows.CloseHandle(handle)
			return nil
		}
		s.listen = handle
		s.mu.Unlock()
		// Overlapped connect. Shutdown aborts this pending IRP with CancelIoEx
		// (see close): closing the handle while the connect is queued would
		// deadlock the close. A client that connects first yields
		// ERROR_PIPE_CONNECTED, which is also a connected pipe.
		connectEvent, err := windows.CreateEvent(nil, 0, 0, nil)
		if err != nil {
			windows.CloseHandle(handle)
			return err
		}
		connectOvl := &windows.Overlapped{HEvent: connectEvent}
		var connectDone uint32
		connectErr := windows.ConnectNamedPipe(handle, connectOvl)
		if isOverlappedPending(connectErr) {
			windows.WaitForSingleObject(connectEvent, windows.INFINITE)
			connectErr = windows.GetOverlappedResult(handle, connectOvl, &connectDone, false)
		}
		windows.CloseHandle(connectEvent)
		s.mu.Lock()
		s.listen = 0
		closed := s.closed
		s.mu.Unlock()
		if connectErr != nil {
			var errno windows.Errno
			pipeWasConnected := errors.As(connectErr, &errno) && errno == windows.ERROR_PIPE_CONNECTED
			if !pipeWasConnected {
				windows.CloseHandle(handle)
				if ctx.Err() != nil || closed || s.isClosed() {
					return nil
				}
				return connectErr
			}
		}
		if closed {
			windows.CloseHandle(handle)
			return nil
		}
		s.serveClient(handle)
	}
}

func (s *ipcServer) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// serveClient runs one admitted connection: the first hello binds the pipe
// (TOFU), then commands drive the hub and every frame is answered or dropped.
func (s *ipcServer) serveClient(handle windows.Handle) {
	readEvent, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		return
	}
	writeEvent, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		windows.CloseHandle(handle)
		windows.CloseHandle(readEvent)
		return
	}
	client := &ipcClient{
		handle:     handle,
		readEvent:  readEvent,
		writeEvent: writeEvent,
		readOvl:    &windows.Overlapped{HEvent: readEvent},
		writeOvl:   &windows.Overlapped{HEvent: writeEvent},
		send:       make(chan []byte, 64),
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		windows.CloseHandle(handle)
		windows.CloseHandle(readEvent)
		windows.CloseHandle(writeEvent)
		return
	}
	s.clients[client] = struct{}{}
	s.mu.Unlock()
	client.wg.Add(1)
	go func() {
		defer client.wg.Done()
		s.writePump(client)
	}()
	// The connection goroutine owns the handle: stop producers, let the pump
	// finish or abort, then close the handle and events.
	defer func() {
		s.finishClient(client)
		client.wg.Wait()
		windows.CloseHandle(handle)
		windows.CloseHandle(readEvent)
		windows.CloseHandle(writeEvent)
	}()

	buffer := make([]byte, maxIpcFrame)
	helloDone := false
	var sid string
	var sidErr error
	for {
		if s.isClosed() {
			return
		}
		windows.ResetEvent(client.readEvent)
		var read uint32
		err := windows.ReadFile(handle, buffer, &read, client.readOvl)
		if isOverlappedPending(err) {
			windows.WaitForSingleObject(client.readEvent, windows.INFINITE)
			err = windows.GetOverlappedResult(handle, client.readOvl, &read, false)
		}
		if err != nil {
			var errno windows.Errno
			if errors.As(err, &errno) && errno == windows.ERROR_MORE_DATA {
				s.writeFrame(client, errorIpcFrame("frame_too_large"))
			}
			return
		}
		envelope, err := parseIpcFrame(buffer[:read])
		if err != nil {
			s.writeFrame(client, errorIpcFrame("protocol"))
			return
		}
		if !helloDone {
			if envelope.Type != "hello" {
				s.writeFrame(client, errorIpcFrame("protocol"))
				return
			}
			// Impersonation only works once the server has read data from the
			// pipe, so the identity is resolved here — after the first frame —
			// never at connect time.
			if sidErr == nil && sid == "" {
				sid, sidErr = s.sidFunc(handle)
			}
			if sidErr != nil {
				s.writeFrame(client, errorIpcFrame("ipc_identity_failed"))
				return
			}
			helloDone = true
			if !s.admit(sid) {
				s.writeFrame(client, errorIpcFrame("forbidden_client"))
				return
			}
			s.writeFrame(client, map[string]any{"v": 1, "type": "hello_ok", "service": "link-vpn", "version": version, "pid": os.Getpid()})
			continue
		}
		switch envelope.Type {
		case "hello":
			s.writeFrame(client, map[string]any{"v": 1, "type": "hello_ok", "service": "link-vpn", "version": version, "pid": os.Getpid()})
		case "status":
			s.writeFrame(client, s.hub.statusSnapshot())
		case "connect":
			if envelope.Request == nil {
				s.writeFrame(client, errorIpcFrame("protocol"))
				return
			}
			if err := validateRequest(envelope.Request); err != nil {
				s.writeFrame(client, errorIpcFrame("invalid_request"))
				continue
			}
			if !s.hub.startConnect(*envelope.Request) {
				// A session already owns the tunnel; report its current state.
				s.writeFrame(client, s.hub.statusSnapshot())
			}
		case "disconnect":
			s.hub.disconnect()
		default:
			s.writeFrame(client, errorIpcFrame("protocol"))
			return
		}
	}
}

// admit applies the TOFU binding: the first client to hello binds the pipe
// for the lifetime of the service; any other identity is rejected. The
// binding lives in memory only — a service restart clears it.
func (s *ipcServer) admit(sid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.boundSid == "" {
		s.boundSid = sid
		return true
	}
	return s.boundSid == sid
}

func (s *ipcServer) writeFrame(client *ipcClient, frame map[string]any) {
	data, err := json.Marshal(frame)
	if err != nil {
		return
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return
	}
	select {
	case client.send <- data:
	default:
	}
}

func (s *ipcServer) writePump(client *ipcClient) {
	for data := range client.send {
		windows.ResetEvent(client.writeEvent)
		var written uint32
		err := windows.WriteFile(client.handle, data, &written, client.writeOvl)
		if isOverlappedPending(err) {
			windows.WaitForSingleObject(client.writeEvent, windows.INFINITE)
			err = windows.GetOverlappedResult(client.handle, client.writeOvl, &written, false)
		}
		if err != nil {
			s.finishClient(client)
			return
		}
	}
}

// broadcast forwards one frame to every connected client. Client locks are
// always taken under the server lock, never the other way around. A full
// queue drops that client.
func (s *ipcServer) broadcast(frame map[string]any) {
	data, err := json.Marshal(frame)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for client := range s.clients {
		client.mu.Lock()
		if !client.closed {
			select {
			case client.send <- data:
			default:
				client.closed = true
				delete(s.clients, client)
				close(client.send)
			}
		}
		client.mu.Unlock()
	}
}

// finishClient stops accepting frames for a client; the writer flushes what
// is already queued (error replies included) and then closes the handle,
// which also aborts the blocked read.
func (s *ipcServer) finishClient(client *ipcClient) {
	s.mu.Lock()
	client.mu.Lock()
	if !client.closed {
		client.closed = true
		delete(s.clients, client)
		close(client.send)
	}
	client.mu.Unlock()
	s.mu.Unlock()
}

// close shuts the whole server down without waiting for clients: pending
// reads and writes abort immediately. Frames in flight may be lost, which is
// why the stop path broadcasts service_stopped before calling close. The
// listen handle is cancelled here but closed by serve, which owns it.
func (s *ipcServer) close() {
	s.mu.Lock()
	s.closed = true
	listen := s.listen
	clients := make([]*ipcClient, 0, len(s.clients))
	for client := range s.clients {
		clients = append(clients, client)
	}
	s.clients = map[*ipcClient]struct{}{}
	s.mu.Unlock()
	if listen != 0 {
		// Abort a pending connect; the serve loop then closes the handle.
		_ = windows.CancelIoEx(listen, nil)
	}
	for _, client := range clients {
		s.finishClient(client)
		// Abort parked reads and writes; each connection goroutine's defer then
		// closes the handle once its pump has exited.
		_ = windows.CancelIoEx(client.handle, nil)
	}
}
