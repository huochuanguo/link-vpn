package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const gatewayCacheTTL = 7 * 24 * time.Hour

type gatewayEntry struct {
	Key     string    `json:"key"`
	IP      net.IP    `json:"ip"`
	SavedAt time.Time `json:"saved_at"`
}

func gatewayKey(server, fingerprint string) string {
	sum := sha256.Sum256([]byte(server + "\x00" + strings.ToLower(fingerprint)))
	return hex.EncodeToString(sum[:])
}

// 只有经正常解析、证书验证并完成隧道与路由初始化的连接才可以更新缓存。
func (*serviceRetryState) saveGateway(server, fingerprint string, ip net.IP) {
	dir := os.Getenv("CACHE_DIRECTORY")
	host, _, _ := net.SplitHostPort(server)
	if !filepath.IsAbs(dir) || net.ParseIP(host) != nil || !ip.IsGlobalUnicast() {
		return
	}
	entry := gatewayEntry{Key: gatewayKey(server, fingerprint), IP: ip, SavedAt: time.Now()}
	if err := writePrivateJSON(filepath.Join(dir, "gateway.json"), entry); err != nil {
		emit("gateway_cache_write_failed", nil)
	}
}

func cachedGateway(key string) net.IP {
	dir := os.Getenv("CACHE_DIRECTORY")
	if !filepath.IsAbs(dir) {
		return nil
	}
	data, err := readProtectedFile(dir, "gateway.json", 1024)
	var entry gatewayEntry
	if err != nil || json.Unmarshal(data, &entry) != nil || entry.Key != key || !entry.IP.IsGlobalUnicast() {
		return nil
	}
	if age := time.Since(entry.SavedAt); age < 0 || age >= gatewayCacheTTL {
		return nil
	}
	return entry.IP
}

func (state *serviceRetryState) resetDNSFailure() {
	state.LastDNSFailure = ""
}

func (state *serviceRetryState) fallbackGateway(server, fingerprint string) net.IP {
	key := gatewayKey(server, fingerprint)
	consecutive := state.LastDNSFailure == key
	state.LastDNSFailure = key
	if !consecutive {
		return nil
	}
	return cachedGateway(key)
}
