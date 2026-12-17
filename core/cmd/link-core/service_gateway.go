package main

import (
	"context"
	"errors"
	"net"
	"time"
)

// 只有 Linux 后台服务提供网关缓存。桌面端和 Windows 服务始终使用系统解析。
type gatewayCache interface {
	resetDNSFailure()
	fallbackGateway(server, fingerprint string) net.IP
	saveGateway(server, fingerprint string, ip net.IP)
}

// 只输出固定分类，原始错误可能包含网关域名和本机 DNS 地址。
func lookupFailureReason(err error) string {
	var dnsErr *net.DNSError
	switch {
	case err == nil:
		return "empty"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &dnsErr):
		switch {
		case dnsErr.Timeout():
			return "timeout"
		case dnsErr.IsNotFound:
			return "not_found"
		case dnsErr.Temporary():
			return "temporary"
		}
	}
	return "lookup_error"
}

func resolveGateway(ctx context.Context, server, fingerprint string, cache gatewayCache,
	lookup func(context.Context, string) ([]net.IPAddr, error)) ([]net.IP, bool, error) {
	host, _, _ := net.SplitHostPort(server)
	resolveCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	resolved, err := lookup(resolveCtx, host)
	cancel()
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	if err == nil && len(resolved) != 0 {
		if cache != nil {
			cache.resetDNSFailure()
		}
		addresses := make([]net.IP, 0, len(resolved))
		for _, addr := range resolved {
			addresses = append(addresses, addr.IP)
		}
		return addresses, false, nil
	}
	reason := lookupFailureReason(err)
	if cache != nil && net.ParseIP(host) == nil {
		if ip := cache.fallbackGateway(server, fingerprint); ip != nil {
			emit("gateway_cache_used", map[string]any{"reason": reason})
			return []net.IP{ip}, true, nil
		}
	}
	emit("error", map[string]any{"code": "resolve_failed", "reason": reason})
	return nil, false, errors.New("server resolution failed")
}
