package easyconnect

import (
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
	"inet.af/netaddr"
)

func TestParseExplicitICMPResourcesWithoutPorts(t *testing.T) {
	resource := `<Resource><Rcs>
		<Rc type="1" proto="2" host="192.0.2.10" />
		<Rc type="1" proto="2" host="192.0.2.20~192.0.2.22;192.0.2.30" port="" />
		<Rc type="2" proto="2" host="192.0.2.40" port="0" />
		<Rc type="1" proto="0" host="192.0.2.50" port="22~22" />
		<Rc type="1" proto="0" host="192.0.2.60"/>
		<Rc type="1" proto="1" host="192.0.2.61" port="" />
		<Rc type="1" proto="-1" host="192.0.2.62" port="" />
	</Rcs><Dns data="" dnsserver="192.0.2.53" /></Resource>`
	var c Client
	if err := c.parseResources(resource); err != nil {
		t.Fatal(err)
	}
	index := ipresource.New(c.ipResources)
	for _, tc := range []struct {
		host, protocol string
		port           int
		want           bool
	}{
		{"192.0.2.10", "icmp", 0, true}, // omitted port
		{"192.0.2.21", "icmp", 0, true}, // range with empty port
		{"192.0.2.30", "icmp", 0, true}, // another host without a paired port
		{"192.0.2.40", "icmp", 0, true}, // firmware placeholder
		{"192.0.2.23", "icmp", 0, false},
		{"192.0.2.10", "tcp", 22, false},
		{"192.0.2.50", "tcp", 22, true},
		{"192.0.2.50", "tcp", 23, false},
		{"192.0.2.50", "icmp", 0, false},
		{"192.0.2.60", "tcp", 22, false},
		{"192.0.2.61", "udp", 53, false},
		{"192.0.2.62", "icmp", 0, false},
	} {
		ip := net.ParseIP(tc.host)
		if _, got := index.Match(ip, tc.protocol, tc.port); got != tc.want {
			t.Errorf("resource match %s %s:%d = %v, want %v", tc.host, tc.protocol, tc.port, got, tc.want)
		}
	}
	if !c.ipSet.Contains(netaddr.MustParseIP("192.0.2.21")) || c.ipSet.Contains(netaddr.MustParseIP("192.0.2.23")) {
		t.Error("explicit ICMP resource must add only its authorized range to the route set")
	}
}

func TestParseResourcesPreservesMultipleRulesForDomain(t *testing.T) {
	resource := `<Resource><Rcs>
		<Rc type="1" proto="0" host="www.cnki.net" port="443~443" />
		<Rc type="1" proto="0" host="www.cnki.net" port="80~80" />
	</Rcs><Dns data="" dnsserver="10.0.0.1" /></Resource>`
	c := &Client{useDomainResource: true}
	if err := c.parseResources(resource); err != nil {
		t.Fatalf("parseResources() error = %v", err)
	}

	rules := c.domainResources["www.cnki.net"]
	if len(rules) != 2 {
		t.Fatalf("domain rules = %#v, want 2 rules", rules)
	}
	for _, port := range []int{80, 443} {
		if _, ok := client.MatchDomainResource(rules, "tcp", port); !ok {
			t.Fatalf("domain rules did not match tcp/%d: %#v", port, rules)
		}
	}
}
