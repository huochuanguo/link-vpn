package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var serviceMode bool
var serviceExitCode = 1

// Versioned envelope shared with server/cli.py. The version is authenticated
// as additional data; there is no unencrypted or legacy-format fallback.
const credentialMagic = "LVPNCRED\x01"
const maxServiceCredential = 12000 + len(credentialMagic) + 12 + 16

// Certificate, configuration and login failures require an operator's decision.
// Do not repeatedly submit a bad password or silently trust a new certificate.
func permanentServiceError(code any) bool {
	switch code {
	case "invalid_request", "isolation_failed", "certificate_changed", "certificate_expired",
		"legacy_confirmation_required", "authentication_failed", "interface_in_use",
		"interface_failed", "no_routes", "privilege_drop_failed":
		return true
	}
	return false
}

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

func readProtectedCredential(directory, name string, limit int) ([]byte, error) {
	file, err := os.OpenFile(filepath.Join(directory, name), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open service credential")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !protectedCredentialMode(file, info) {
		return nil, errors.New("service credential permissions are invalid")
	}
	data, err := io.ReadAll(io.LimitReader(file, int64(limit)+1))
	if err != nil || len(data) > limit {
		return nil, errors.New("service credential is too large or unreadable")
	}
	return data, nil
}

func readServiceRequest(directory string) (Request, error) {
	if !filepath.IsAbs(directory) {
		return Request{}, errors.New("systemd credential directory is required")
	}
	encrypted, err := readProtectedCredential(directory, "connection.cred", maxServiceCredential)
	if err != nil {
		return Request{}, err
	}
	if !bytes.HasPrefix(encrypted, []byte(credentialMagic)) || len(encrypted) < len(credentialMagic)+12+16 {
		return Request{}, errors.New("service credential format is invalid")
	}
	key, err := readProtectedCredential(directory, "master.key", 32)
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

func serviceMain() int {
	serviceMode = true
	req, err := readServiceRequest(os.Getenv("CREDENTIALS_DIRECTORY"))
	if err != nil {
		emit("error", map[string]any{"code": "invalid_request"})
		return 78
	}
	// systemd owns lifetime through SIGTERM; closed stdin must not disconnect it.
	err = runRequest(req, nil)
	notifySystemd("STOPPING=1\nSTATUS=VPN disconnected")
	emit("stopped", map[string]any{"ok": err == nil})
	if err != nil {
		return serviceExitCode
	}
	return 0
}
