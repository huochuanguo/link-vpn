package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var serviceExitCode = 1

// Versioned envelope shared with server/cli.py. The version is authenticated
// as additional data; there is no unencrypted or legacy-format fallback.
const credentialMagic = "LVPNCRED\x01"
const maxServiceCredential = 12000 + len(credentialMagic) + 12 + 16

// systemd may keep a credential root-owned and grant read access to its
// DynamicUser with a POSIX ACL. stat reports the ACL mask as the group mode
// bits (0440); the owning group itself has no permissions.
func isSystemdCredentialACL(acl []byte, uid uint32) bool {
	const undefinedID = ^uint32(0)
	expected := [...]struct {
		tag, permissions uint16
		id               uint32
	}{
		{0x01, 4, undefinedID}, // ACL_USER_OBJ: root owner can read
		{0x02, 4, uid},         // ACL_USER: only the running DynamicUser can read
		{0x04, 0, undefinedID}, // ACL_GROUP_OBJ: no access
		{0x10, 4, undefinedID}, // ACL_MASK: at most read
		{0x20, 0, undefinedID}, // ACL_OTHER: no access
	}
	// Linux system.posix_acl_access: version (u32), then 8-byte entries.
	if uid == 0 || len(acl) != 4+8*len(expected) || binary.LittleEndian.Uint32(acl) != 2 {
		return false
	}
	for i, entry := range expected {
		data := acl[4+8*i:]
		if binary.LittleEndian.Uint16(data) != entry.tag || binary.LittleEndian.Uint16(data[2:]) != entry.permissions || binary.LittleEndian.Uint32(data[4:]) != entry.id {
			return false
		}
	}
	return true
}

func protectedCredentialMode(file *os.File, info os.FileInfo) bool {
	if !info.Mode().IsRegular() {
		return false
	}
	mode := info.Mode().Perm()
	if mode&0077 == 0 {
		return true
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if mode != 0440 || !ok || stat.Uid != 0 || stat.Gid != 0 {
		return false
	}
	var acl [4 + 5*8]byte
	n, err := unix.Fgetxattr(int(file.Fd()), "system.posix_acl_access", acl[:])
	return err == nil && n == len(acl) && isSystemdCredentialACL(acl[:], uint32(os.Geteuid()))
}

func readProtectedFile(directory, name string, limit int) ([]byte, error) {
	file, err := os.OpenFile(filepath.Join(directory, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open protected file")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !protectedCredentialMode(file, info) {
		return nil, errors.New("protected file permissions are invalid")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("protected file is too large or unreadable")
	}
	return data, nil
}

func readServiceRequest(directory string) (Request, error) {
	if !filepath.IsAbs(directory) {
		return Request{}, errors.New("systemd credential directory is required")
	}
	encrypted, err := readProtectedFile(directory, "connection.cred", maxServiceCredential)
	if err != nil {
		return Request{}, err
	}
	if !bytes.HasPrefix(encrypted, []byte(credentialMagic)) || len(encrypted) < len(credentialMagic)+12+16 {
		return Request{}, errors.New("service credential format is invalid")
	}
	key, err := readProtectedFile(directory, "master.key", 32)
	if err != nil {
		return Request{}, err
	}
	defer clear(key)
	if len(key) != 32 {
		return Request{}, errors.New("service credential key is invalid")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Request{}, errors.New("cannot initialize credential cipher")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return Request{}, errors.New("cannot initialize credential cipher")
	}
	nonce := encrypted[len(credentialMagic) : len(credentialMagic)+aead.NonceSize()]
	data, err := aead.Open(nil, nonce, encrypted[len(credentialMagic)+aead.NonceSize():], []byte(credentialMagic))
	if err != nil {
		return Request{}, errors.New("service credential authentication failed")
	}
	defer clear(data)
	// Accept one complete JSON document, including pretty-printed JSON. The
	// request decoder rejects extra fields and additional JSON documents.
	// readRequest uses a single-line control protocol; compact whitespace first.
	var compact bytes.Buffer
	defer func() { clear(compact.Bytes()) }()
	if err := json.Compact(&compact, data); err != nil {
		return Request{}, errors.New("service credential is invalid")
	}
	compact.WriteByte('\n')
	return readRequest(bufio.NewReaderSize(&compact, 16384))
}

func notifySystemd(message string) {
	address := os.Getenv("NOTIFY_SOCKET")
	if address == "" || (!strings.HasPrefix(address, "/") && !strings.HasPrefix(address, "@")) {
		return
	}
	connection, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
	if err != nil {
		return
	}
	defer connection.Close()
	connection.SetWriteDeadline(time.Now().Add(time.Second))
	_, _ = connection.Write([]byte(message))
}

// serviceEmit keeps the journal free of per-second traffic events, reports
// readiness to systemd, and latches the permanent-error exit code.
func serviceEmit(fields map[string]any) {
	event, _ := fields["event"].(string)
	if event == "traffic" {
		return
	}
	if event == "connected" {
		notifySystemd("READY=1\nSTATUS=VPN connected")
	}
	if event == "error" && permanentServiceError(fields["code"]) {
		serviceExitCode = 78
	}
	defaultEmit(fields)
}

func serviceMain() int {
	setEmitSink(serviceEmit)
	req, err := readServiceRequest(os.Getenv("CREDENTIALS_DIRECTORY"))
	if err != nil {
		emit("error", map[string]any{"code": "invalid_request"})
		return 78
	}
	// 退避等待与连接使用同一信号上下文，systemd 停止服务时两者都能取消。
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer cancel()
	return runServiceConnection(ctx, func(state *serviceRetryState, connected func()) error {
		return runRequest(ctx, req, nil, state, connected)
	})
}

// runPlatformServiceArgs recognizes the systemd service entry point.
func runPlatformServiceArgs(args []string) (int, bool) {
	if len(args) == 2 && args[1] == "--service" {
		return serviceMain(), true
	}
	return 0, false
}

// 仅 systemd 服务在快速重试结束后重启并转入低频重试。Windows 仍使用原有时间窗口。
func (state serviceRetryState) planSystemd(now time.Time) (wait time.Duration, restart bool) {
	if state.Slow {
		// 切换阶段后的新进程立即尝试一次，后续失败才按半小时退避。
		if state.Attempts == 0 {
			return 0, false
		}
		return serviceSlowInterval - serviceRestartDelay, false
	}
	wait, allowed := state.plan(now, serviceRestartDelay)
	if !allowed {
		// 给下一次由 systemd 拉起的新进程预留 RestartSec。
		return max(0, state.Until.Sub(now)-serviceRestartDelay), true
	}
	return wait, false
}

func runServiceConnection(ctx context.Context, connect func(*serviceRetryState, func()) error) int {
	runtimeDir := os.Getenv("RUNTIME_DIRECTORY")
	if !filepath.IsAbs(runtimeDir) {
		return serviceRetryStateFailure()
	}
	path := filepath.Join(runtimeDir, "retry.json")
	state, err := readServiceRetry(path)
	if err != nil {
		return serviceRetryStateFailure()
	}
	initial := !state.Slow && state.Until.IsZero()
	wait, restart := state.planSystemd(time.Now())
	if wait > 0 {
		notifySystemd(fmt.Sprintf("EXTEND_TIMEOUT_USEC=%d\nSTATUS=Waiting to retry VPN connection", (wait + serviceStartupBudget).Microseconds()))
		emit("retry_wait", map[string]any{"attempt": state.Attempts + 1, "seconds": int(wait.Seconds()), "slow": state.Slow, "restart": restart})
	}
	if waitForServiceRetry(ctx, wait) != nil {
		return 0
	}
	now := time.Now()
	if restart || (!initial && !state.Slow && !now.Before(state.Until)) {
		// 原子替换本轮状态后退出，由 systemd 重新加载凭据并拉起全新进程。
		// 不在服务内调用 systemctl，避免与手动停止竞争或额外授予管理权限。
		if err := writeServiceRetry(path, serviceRetryState{Slow: true, LastDNSFailure: state.LastDNSFailure}); err != nil {
			return serviceRetryStateFailure()
		}
		emit("retry_restart", map[string]any{"attempts": state.Attempts, "restart_seconds": int(serviceRestartDelay.Seconds())})
		return 1
	}
	if initial {
		state.Until = now.Add(serviceRetryWindow)
	} else {
		state.Attempts++
	}
	// 先保存次数，但只在内存中保留上次解析失败。若本次连接中途被杀，
	// 下一进程不能把未完成的尝试也当成一次解析失败。
	pending := state
	pending.LastDNSFailure = ""
	if err := writeServiceRetry(path, pending); err != nil {
		return serviceRetryStateFailure()
	}
	err = connect(&state, func() {
		initial = true
		state = serviceRetryState{}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			emit("error", map[string]any{"code": "retry_state_cleanup_failed"})
		}
	})
	notifySystemd("STOPPING=1\nSTATUS=VPN disconnected")
	emit("stopped", map[string]any{"ok": err == nil})
	if err == nil || ctx.Err() != nil {
		return 0
	}
	if serviceExitCode == 1 && (initial || state.LastDNSFailure != "") {
		if initial {
			// 首次失败或已建立的隧道断开时才开始新一轮快速重试。
			state.Until = time.Now().Add(serviceRetryWindow)
		}
		if err := writeServiceRetry(path, state); err != nil {
			return serviceRetryStateFailure()
		}
	}
	return serviceExitCode
}

func serviceRetryStateFailure() int {
	emit("error", map[string]any{"code": "retry_state_failed"})
	return serviceRetryStopped
}
