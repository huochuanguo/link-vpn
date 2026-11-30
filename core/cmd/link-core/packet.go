package main

import (
	"encoding/binary"
	"io"
	"net"

	"github.com/mythologyli/zju-connect/internal/ipresource"
)

// IP routes send every protocol and port for a destination to the TUN.
// Check resource rules before handing a packet to the gateway. Legacy gateways
// that enumerate only TCP and UDP resources may handle ordinary ping themselves.
func sendIPv4Packet(out io.Writer, packet []byte, address net.IP, resources *ipresource.Index, legacy bool) (bool, error) {
	if len(packet) < 20 || packet[0]>>4 != 4 || !net.IP(packet[12:16]).Equal(address) {
		return false, nil
	}
	headerLength := int(packet[0]&0xf) * 4
	if headerLength < 20 || headerLength > len(packet) || int(binary.BigEndian.Uint16(packet[2:4])) != len(packet) {
		return false, nil
	}
	// Fragments do not necessarily carry verifiable transport headers. The
	// only flag allowed here is Don't Fragment.
	if binary.BigEndian.Uint16(packet[6:8])&0xbfff != 0 {
		return false, nil
	}
	transport := packet[headerLength:]
	var protocol string
	var port uint16
	switch packet[9] {
	case 6: // TCP
		if len(transport) < 20 {
			return false, nil
		}
		headerSize := int(transport[12]>>4) * 4
		if headerSize < 20 || headerSize > len(transport) {
			return false, nil
		}
		protocol, port = "tcp", binary.BigEndian.Uint16(transport[2:4])
	case 17: // UDP
		if len(transport) < 8 || int(binary.BigEndian.Uint16(transport[4:6])) != len(transport) {
			return false, nil
		}
		protocol, port = "udp", binary.BigEndian.Uint16(transport[2:4])
	case 1: // ICMP
		if len(transport) < 8 {
			return false, nil
		}
		protocol = "icmp"
	default:
		return false, nil
	}
	if protocol != "icmp" && port == 0 {
		return false, nil
	}
	destination := net.IP(packet[16:20])
	_, allowed := resources.Match(destination, protocol, int(port))
	if !allowed && legacy && protocol == "icmp" && headerLength == 20 && transport[0] == 8 && transport[1] == 0 {
		// Only Echo Request, without IP options, can use the legacy path.
		allowed = resources.LegacyEchoDestination(destination)
	}
	if !allowed {
		return false, nil
	}
	n, err := out.Write(packet)
	if err == nil && n != len(packet) {
		err = io.ErrShortWrite
	}
	return true, err
}
