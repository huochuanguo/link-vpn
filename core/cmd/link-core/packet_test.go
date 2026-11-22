package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"

	"github.com/mythologyli/zju-connect/client"
	"github.com/mythologyli/zju-connect/internal/ipresource"
)

func testOutboundIPv4(src, dst net.IP, protocol byte, port uint16) []byte {
	length := 40
	if protocol != 6 {
		length = 28
	}
	packet := make([]byte, length)
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(length))
	packet[9] = protocol
	copy(packet[12:16], src.To4())
	copy(packet[16:20], dst.To4())
	binary.BigEndian.PutUint16(packet[22:24], port)
	if protocol == 6 {
		packet[32] = 5 << 4
	} else if protocol == 17 {
		binary.BigEndian.PutUint16(packet[24:26], uint16(length-20))
	}
	return packet
}

func TestOutboundPacketHonorsServerResources(t *testing.T) {
	assigned := net.IPv4(192, 0, 2, 25)
	ssh := net.IPv4(198, 51, 100, 10)
	dns := net.IPv4(198, 51, 100, 11)
	index := ipresource.New([]client.IPResource{
		{IPMin: ssh, IPMax: ssh, PortMin: 22, PortMax: 22, Protocol: "tcp"},
		{IPMin: dns, IPMax: dns, PortMin: 53, PortMax: 53, Protocol: "udp"},
		{IPMin: dns, IPMax: dns, Protocol: "icmp"},
	})
	sshPacket := testOutboundIPv4(assigned, ssh, 6, 22)
	firstFragment := bytes.Clone(sshPacket)
	firstFragment[6] = 0x20
	laterFragment := bytes.Clone(sshPacket)
	laterFragment[7] = 0x01
	badHeader := bytes.Clone(sshPacket)
	badHeader[0] = 0x44
	for _, tc := range []struct {
		name   string
		packet []byte
		want   bool
	}{
		{"allowed SSH", sshPacket, true},
		{"allowed UDP DNS", testOutboundIPv4(assigned, dns, 17, 53), true},
		{"allowed ICMP", testOutboundIPv4(assigned, dns, 1, 0), true},
		{"same IP wrong port", testOutboundIPv4(assigned, ssh, 6, 23), false},
		{"same IP and port wrong protocol", testOutboundIPv4(assigned, ssh, 17, 22), false},
		{"same IP ICMP without resource", testOutboundIPv4(assigned, ssh, 1, 0), false},
		{"other IP same port", testOutboundIPv4(assigned, dns, 6, 22), false},
		{"wrong source", testOutboundIPv4(dns, ssh, 6, 22), false},
		{"truncated packet", sshPacket[:35], false},
		{"invalid IPv4 header", badHeader, false},
		{"first fragment", firstFragment, false},
		{"later fragment", laterFragment, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var tunnel bytes.Buffer
			sent, err := sendIPv4Packet(&tunnel, tc.packet, assigned, index)
			if err != nil || sent != tc.want || (tc.want && !bytes.Equal(tunnel.Bytes(), tc.packet)) || (!tc.want && tunnel.Len() != 0) {
				t.Fatalf("forwarded=%v, bytes=%d, error=%v; want forwarded=%v", sent, tunnel.Len(), err, tc.want)
			}
		})
	}
}
