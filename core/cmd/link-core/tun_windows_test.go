package main

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestWindowsResourceRoutes(t *testing.T) {
	for _, cidr := range []string{"192.0.2.248/30", "192.0.2.252/31", "192.0.2.192/27", "10.0.0.0/8", "192.0.2.251/32"} {
		t.Run(cidr, func(t *testing.T) {
			var calls []string
			r := newWindowsRouteManager(func(p netip.Prefix, via netip.Addr, metric uint32) error {
				if metric != 1 {
					t.Fatalf("metric = %d", metric)
				}
				calls = append(calls, "+"+p.String()+" "+via.String())
				return nil
			}, func(p netip.Prefix, via netip.Addr) error {
				calls = append(calls, "-"+p.String()+" "+via.String())
				return nil
			})
			if err := r.track(cidr); err != nil || len(r.added) != 1 {
				t.Fatalf("track: %v, routes: %v", err, r.added)
			}
			if err := r.removeAll(); err != nil {
				t.Fatal(err)
			}
			p := netip.MustParsePrefix(cidr)
			base := p.Addr().String()
			host := base + "/32 0.0.0.0"
			want := []string{"+" + host}
			if p.Bits() < 32 {
				want = append(want, "+"+cidr+" "+base, "-"+cidr+" "+base)
			}
			want = append(want, "-"+host)
			if !slices.Equal(calls, want) {
				t.Fatalf("calls = %v, want %v", calls, want)
			}
		})
	}
}

func TestWindowsRouteRollback(t *testing.T) {
	for _, failAt := range []int{1, 2} {
		adds, removes := 0, 0
		failure := errors.New("add failed")
		r := newWindowsRouteManager(func(netip.Prefix, netip.Addr, uint32) error {
			adds++
			if adds == failAt {
				return failure
			}
			return nil
		}, func(p netip.Prefix, via netip.Addr) error {
			removes++
			if p.String() != "192.0.2.248/32" || via != netip.IPv4Unspecified() {
				t.Fatalf("unexpected rollback %s via %s", p, via)
			}
			return nil
		})
		for _, invalid := range []string{"bad", "0.0.0.0/0", "::1/128", "192.0.2.251/30"} {
			if r.track(invalid) == nil || adds != 0 {
				t.Fatalf("invalid route: %s", invalid)
			}
		}
		if err := r.track("192.0.2.248/30"); !errors.Is(err, failure) {
			t.Fatal(err)
		}
		if err := r.removeAll(); err != nil || removes != failAt-1 {
			t.Fatalf("rollback: %v, removes = %d", err, removes)
		}
	}
}
