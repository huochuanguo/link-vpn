package main

import (
	"errors"
	"testing"
)

func TestRouteManagerTracksOnlySuccessfulAdds(t *testing.T) {
	var calls []string
	routes := newRouteManager(
		func(cidr string) error {
			calls = append(calls, "add:"+cidr)
			if cidr == "10.9.0.0/24" {
				return errors.New("synthetic install failure")
			}
			return nil
		},
		func(cidr string) error {
			calls = append(calls, "del:"+cidr)
			return nil
		},
	)
	for _, cidr := range []string{"10.0.1.0/24", "10.9.0.0/24", "10.0.2.0/24"} {
		if err := routes.track(cidr); err != nil && cidr != "10.9.0.0/24" {
			t.Fatalf("unexpected track error for %s: %v", cidr, err)
		}
	}
	if got := len(calls); got != 3 {
		t.Fatalf("add calls = %d, want 3: %v", got, calls)
	}
	if err := routes.removeAll(); err != nil {
		t.Fatalf("removeAll: %v", err)
	}
	want := []string{"add:10.0.1.0/24", "add:10.9.0.0/24", "add:10.0.2.0/24", "del:10.0.2.0/24", "del:10.0.1.0/24"}
	if len(calls) != len(want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	for i := range want {
		if calls[i] != want[i] {
			t.Fatalf("calls = %v, want %v", calls, want)
		}
	}
}

func TestRouteManagerRemoveAllReportsEveryFailure(t *testing.T) {
	routes := newRouteManager(
		func(string) error { return nil },
		func(cidr string) error {
			if cidr == "10.0.1.0/24" {
				return errors.New("synthetic removal failure")
			}
			return nil
		},
	)
	for _, cidr := range []string{"10.0.1.0/24", "10.0.2.0/24"} {
		if err := routes.track(cidr); err != nil {
			t.Fatal(err)
		}
	}
	err := routes.removeAll()
	if err == nil {
		t.Fatal("removal failure was not reported")
	}
	if len(routes.added) != 0 {
		t.Fatal("tracked routes were not cleared")
	}
	// A second cleanup pass is a no-op and stays silent.
	if err := routes.removeAll(); err != nil {
		t.Fatalf("second removeAll: %v", err)
	}
}
