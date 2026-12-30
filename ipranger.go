package ipranger

import (
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/networkpolicy"
	iputil "github.com/projectdiscovery/utils/ip"
	"github.com/yl2chen/cidranger"
)

type IPRanger struct {
	sync.RWMutex

	Np            *networkpolicy.NetworkPolicy
	iprangerop    cidranger.Ranger
	Hosts         *hybrid.HybridMap
	Stats         Stats
	CoalescedIPV4 []*net.IPNet
	CoalescedIPV6 []*net.IPNet

	// hostsMu makes an update of Hosts one step. It is not the embedded mutex,
	// which would block Contains during the disk access.
	hostsMu sync.Mutex
}

func New() (*IPRanger, error) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return nil, err
	}
	var np networkpolicy.NetworkPolicy

	return &IPRanger{Np: &np, iprangerop: cidranger.NewPCTrieRanger(), Hosts: hm}, nil
}

func (ir *IPRanger) ContainsAll(hosts ...string) bool {
	for _, host := range hosts {
		if !ir.Contains(host) {
			return false
		}
	}
	return true
}

func (ir *IPRanger) ContainsAny(hosts ...string) bool {
	for _, host := range hosts {
		if ir.Contains(host) {
			return true
		}
	}
	return false
}

func (ir *IPRanger) Contains(host string) bool {
	ir.RLock()
	defer ir.RUnlock()

	// not valid => not contained
	if !ir.Np.Validate(host) {
		return false
	}

	// ip => check internal ip ranger
	if iputil.IsIP(host) {
		if ok, err := ir.iprangerop.Contains(net.ParseIP(host)); err == nil {
			return ok
		}
	}

	// A cidr added with Add is held by the trie, not by Hosts, so check
	// the trie for it as well.
	if iputil.IsCIDR(host) {
		if network, err := ir.asIPNet(host); err == nil {
			if held, err := ir.holdsNetwork(network); err == nil && held {
				return true
			}
		}
	}

	// fqdn, cidr => check hmap
	_, ok := ir.Hosts.Get(host)
	return ok
}

func (ir *IPRanger) Add(host string) error {
	// skip invalid
	if !ir.Np.Validate(host) {
		return errors.New("invalid host")
	}

	// skip already contained
	if ir.Contains(host) {
		return errors.New("host already added")
	}

	// ips: valid + new => add
	if iputil.IsIP(host) {
		if ir.Np.Validate(host) {
			return ir.add(host)
		}
		return errors.New("invalid ip")
	}

	return ir.add(host)
}

func (ir *IPRanger) asIPNet(host string) (*net.IPNet, error) {
	var (
		network *net.IPNet
		err     error
	)
	switch {
	case iputil.IsCIDR(host):
		_, network, err = net.ParseCIDR(host)
	case isIPv4Mapped(host):
		// Mapped addresses are IPv4 hosts written in IPv6 form. Store them as
		// IPv4 /32, matching mapped CIDRs such as ::ffff:192.0.2.0/120.
		// IsIPv4 is true for the dotted spelling, and appending /32 to that
		// string makes Go parse an IPv6 prefix (::/32) instead of one host.
		network = iputil.AsIPV4IpNet(net.ParseIP(host).To4().String())
	case iputil.IsIPv4(host):
		network = iputil.AsIPV4IpNet(host)
	case iputil.IsIPv6(host):
		network = iputil.AsIPV6IpNet(host)
	default:
		err = errors.New("unsupported ip/cidr type")
	}

	return network, err
}

// isIPv4Mapped reports whether host is an IPv4 address written in IPv6 form,
// such as ::ffff:192.0.2.10 or ::ffff:c000:20a.
func isIPv4Mapped(host string) bool {
	if !iputil.IsIPv6(host) {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.To4() != nil
}

func (ir *IPRanger) add(host string) error {
	ir.Lock()
	defer ir.Unlock()

	if iputil.IsIP(host) || iputil.IsCIDR(host) {
		network, err := ir.asIPNet(host)
		if err != nil {
			return err
		}
		// Add's contains-check does not look at the trie for a cidr, and the
		// trie keeps one entry per network, so inserting a network it already
		// holds only replaces that entry and must not be counted again
		held, err := ir.holdsNetwork(network)
		if err != nil {
			return err
		}
		if held {
			return errors.New("host already added")
		}
		// count the addresses only when the trie actually accepts the
		// network; a failed insert must not inflate the stats
		if err := ir.iprangerop.Insert(cidranger.NewBasicRangerEntry(*network)); err != nil {
			return err
		}
		atomic.AddUint64(&ir.Stats.IPS, mapcidr.AddressCountIpnet(network))
		return nil
	}

	return nil
}

// holdsNetwork reports whether the trie has an entry for exactly network.
func (ir *IPRanger) holdsNetwork(network *net.IPNet) (bool, error) {
	entries, err := ir.iprangerop.ContainingNetworks(network.IP)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		held := entry.Network()
		if held.String() == network.String() {
			return true, nil
		}
	}
	return false, nil
}

func (ir *IPRanger) IsValid(host string) bool {
	return ir.Np.Validate(host)
}

func (ir *IPRanger) Delete(host string) error {
	// if it's an ip convert it to cidr representation
	if iputil.IsIP(host) || iputil.IsCIDR(host) {
		return ir.delete(host)
	}

	return errors.New("only ip or cidr supported")
}

func (ir *IPRanger) delete(host string) error {
	ir.Lock()
	defer ir.Unlock()

	network, err := ir.asIPNet(host)
	if err != nil {
		return err
	}

	// cidranger's Remove returns (nil, nil) when the network is not in the
	// trie, so the counter may only move when an entry was really removed;
	// otherwise deleting an unadded or merely overlapping network underflows
	// the uint64 counter
	removed, err := ir.iprangerop.Remove(*network)
	if err != nil {
		return err
	}
	if removed != nil {
		atomic.AddUint64(&ir.Stats.IPS, -mapcidr.AddressCountIpnet(network))
	}

	return nil
}

func (ir *IPRanger) AddHostWithMetadata(host, metadata string) error {
	if !ir.IsValid(host) {
		return errors.New("invalid host with metadata")
	}
	// cache ip/cidr
	_ = ir.Add(host)

	// The lookup and the store must be one step: callers add hosts
	// concurrently, and two that both read the old list would each store it
	// with only their own hostname appended.
	ir.hostsMu.Lock()
	defer ir.hostsMu.Unlock()

	// dedupe all the hosts and also keep track of ip => host for the output - just append new hostname
	if data, ok := ir.Hosts.Get(host); ok {
		datas := string(data)
		// compare whole entries: "example.com" is not in "www.example.com,other.com"
		if metadata == "" || strings.Contains(","+datas+",", ","+metadata+",") {
			// nothing to add, or host already contained
			return nil
		}
		atomic.AddUint64(&ir.Stats.Hosts, 1)
		if datas == "" {
			// the IP was first added with no hostname
			return ir.Hosts.Set(host, []byte(metadata))
		}
		return ir.Hosts.Set(host, []byte(datas+","+metadata))
	}
	if metadata != "" {
		atomic.AddUint64(&ir.Stats.Hosts, 1)
	}
	return ir.Hosts.Set(host, []byte(metadata))
}

func (ir *IPRanger) HasIP(IP string) bool {
	_, ok := ir.Hosts.Get(IP)
	return ok
}

func (ir *IPRanger) GetHostsByIP(IP string) ([]string, error) {
	dt, ok := ir.Hosts.Get(IP)
	if ok {
		// An IP added with no hostname is stored with an empty value.
		// Splitting that gave one empty hostname instead of the IP.
		var hosts []string
		for _, host := range strings.Split(string(dt), ",") {
			if host != "" {
				hosts = append(hosts, host)
			}
		}
		if len(hosts) > 0 {
			return hosts, nil
		}
	}

	// if not found return the ip
	return []string{IP}, nil
}

func (ir *IPRanger) Close() error {
	return ir.Hosts.Close()
}

func (ir *IPRanger) Shrink() error {
	// shrink all the cidrs and ips currently held by the ranger.
	// Hosts only records entries added through AddHostWithMetadata, and it
	// keeps entries removed with Delete, so the trie is the source of truth:
	// building from Hosts dropped networks added with Add and brought back
	// networks that had been deleted.
	var items []*net.IPNet
	for _, all := range []string{"0.0.0.0/0", "::/0"} {
		_, allNet, err := net.ParseCIDR(all)
		if err != nil {
			return err
		}
		entries, err := ir.iprangerop.CoveredNetworks(*allNet)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			network := entry.Network()
			items = append(items, &network)
		}
	}
	ir.CoalescedIPV4, ir.CoalescedIPV6 = mapcidr.CoalesceCIDRs(items)
	// reset the internal ranger with the new data
	ir.iprangerop = cidranger.NewPCTrieRanger()
	atomic.StoreUint64(&ir.Stats.IPS, 0)
	return ir.addToTcpTrie(ir.CoalescedIPV4, ir.CoalescedIPV6)
}

func (ir *IPRanger) addToTcpTrie(coalescedIpGroups ...[]*net.IPNet) error {
	ir.Lock()
	defer ir.Unlock()

	for _, coalescedIpGroup := range coalescedIpGroups {
		for _, coalescedIP := range coalescedIpGroup {
			err := ir.iprangerop.Insert(cidranger.NewBasicRangerEntry(*coalescedIP))
			if err != nil {
				return err
			}
			atomic.AddUint64(&ir.Stats.IPS, mapcidr.AddressCountIpnet(coalescedIP))
		}
	}
	return nil
}
