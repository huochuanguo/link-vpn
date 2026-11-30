package ipresource

import (
	"encoding/binary"
	"net"
	"sort"

	"github.com/mythologyli/zju-connect/client"
)

type indexedResource struct {
	resource client.IPResource
	start    uint32
	end      uint32
	order    int
}

type node struct {
	resource indexedResource
	maxEnd   uint32
	left     *node
	right    *node
}

type Index struct {
	root      *node
	icmpRules int
}

func New(resources []client.IPResource) *Index {
	indexed := make([]indexedResource, 0, len(resources))
	icmpRules := 0
	for order, resource := range resources {
		start, startOK := IPv4Uint32(resource.IPMin)
		end, endOK := IPv4Uint32(resource.IPMax)
		if !startOK || !endOK || start > end {
			continue
		}
		indexed = append(indexed, indexedResource{resource: resource, start: start, end: end, order: order})
		if resource.Protocol == "icmp" || resource.Protocol == "all" {
			icmpRules++
		}
	}
	sort.SliceStable(indexed, func(i, j int) bool { return indexed[i].start < indexed[j].start })
	return &Index{root: build(indexed), icmpRules: icmpRules}
}

func (i *Index) ICMPRuleCount() int {
	return i.icmpRules
}

// LegacyEchoDestination recognizes only unicast destinations that already have
// a valid transport resource. An explicit IPv4 ICMP policy takes precedence.
func (i *Index) LegacyEchoDestination(destination net.IP) bool {
	if i == nil || i.icmpRules != 0 || !destination.IsGlobalUnicast() {
		return false
	}
	_, ok := i.matchResource(destination, false, func(resource client.IPResource) bool {
		return (resource.Protocol == "tcp" || resource.Protocol == "udp") &&
			resource.PortMin <= resource.PortMax && resource.PortMax >= 1 && resource.PortMin <= 65535
	})
	return ok
}

func build(resources []indexedResource) *node {
	if len(resources) == 0 {
		return nil
	}
	middle := len(resources) / 2
	n := &node{resource: resources[middle]}
	n.left = build(resources[:middle])
	n.right = build(resources[middle+1:])
	n.maxEnd = n.resource.end
	if n.left != nil && n.left.maxEnd > n.maxEnd {
		n.maxEnd = n.left.maxEnd
	}
	if n.right != nil && n.right.maxEnd > n.maxEnd {
		n.maxEnd = n.right.maxEnd
	}
	return n
}

func (i *Index) Match(destination net.IP, protocol string, port int) (client.IPResource, bool) {
	return i.match(destination, protocol, port, false, nil)
}

func (i *Index) MatchLast(destination net.IP, protocol string, port int) (client.IPResource, bool) {
	return i.match(destination, protocol, port, true, nil)
}

func (i *Index) MatchWhere(destination net.IP, protocol string, port int, accept func(client.IPResource) bool) (client.IPResource, bool) {
	return i.match(destination, protocol, port, false, accept)
}

func (i *Index) MatchLastWhere(destination net.IP, protocol string, port int, accept func(client.IPResource) bool) (client.IPResource, bool) {
	return i.match(destination, protocol, port, true, accept)
}

func (i *Index) match(destination net.IP, protocol string, port int, preferLast bool, accept func(client.IPResource) bool) (client.IPResource, bool) {
	return i.matchResource(destination, preferLast, func(resource client.IPResource) bool {
		return (resource.Protocol == protocol || resource.Protocol == "all") &&
			(protocol == "icmp" || resource.PortMin <= port && port <= resource.PortMax) &&
			(accept == nil || accept(resource))
	})
}

func (i *Index) matchResource(destination net.IP, preferLast bool, accept func(client.IPResource) bool) (client.IPResource, bool) {
	ip, ok := IPv4Uint32(destination)
	if !ok || i == nil || i.root == nil {
		return client.IPResource{}, false
	}
	var best *indexedResource
	i.root.match(ip, preferLast, accept, &best)
	if best == nil {
		return client.IPResource{}, false
	}
	return best.resource, true
}

func (n *node) match(ip uint32, preferLast bool, accept func(client.IPResource) bool, best **indexedResource) {
	if n.maxEnd < ip {
		return
	}
	if n.left != nil && n.left.maxEnd >= ip {
		n.left.match(ip, preferLast, accept, best)
	}
	resource := &n.resource
	if resource.start <= ip && ip <= resource.end &&
		accept(resource.resource) &&
		(*best == nil || (!preferLast && resource.order < (*best).order) || (preferLast && resource.order > (*best).order)) {
		*best = resource
	}
	if resource.start <= ip && n.right != nil && n.right.maxEnd >= ip {
		n.right.match(ip, preferLast, accept, best)
	}
}

func IPv4Uint32(ip net.IP) (uint32, bool) {
	ip = ip.To4()
	if ip == nil {
		return 0, false
	}
	return binary.BigEndian.Uint32(ip), true
}
