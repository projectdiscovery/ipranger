package ipranger

import "testing"

// An IPv4-mapped IPv6 address is one IPv4 host written in IPv6 form. Adding
// either the dotted or the hex spelling must store that single address, the
// same way a mapped CIDR such as ::ffff:192.0.2.0/120 is stored as 192.0.2.0/24.
func TestAddIPv4MappedAddress(t *testing.T) {
	for _, host := range []string{"::ffff:192.0.2.10", "::ffff:c000:20a"} {
		t.Run(host, func(t *testing.T) {
			ir := newTestRanger(t)

			if err := ir.Add(host); err != nil {
				t.Fatalf("Add(%q) returned unexpected error: %s", host, err)
			}
			if got := ir.Stats.IPS; got != 1 {
				t.Errorf("Stats.IPS after adding %q = %d, want 1", host, got)
			}
			for _, contained := range []string{host, "192.0.2.10", "::ffff:192.0.2.10", "::ffff:c000:20a"} {
				if !ir.Contains(contained) {
					t.Errorf("Contains(%q) = false after adding %q, want true", contained, host)
				}
			}
			for _, absent := range []string{"::1", "192.0.2.11", "2001:db8::1"} {
				if ir.Contains(absent) {
					t.Errorf("Contains(%q) = true after adding %q, want false", absent, host)
				}
			}

			if err := ir.Shrink(); err != nil {
				t.Fatalf("Shrink returned unexpected error: %s", err)
			}
			if len(ir.CoalescedIPV4) != 1 || ir.CoalescedIPV4[0].String() != "192.0.2.10/32" {
				t.Errorf("CoalescedIPV4 after adding %q = %v, want [192.0.2.10/32]", host, ir.CoalescedIPV4)
			}
			if len(ir.CoalescedIPV6) != 0 {
				t.Errorf("CoalescedIPV6 after adding %q = %v, want empty", host, ir.CoalescedIPV6)
			}
			if !ir.Contains(host) || !ir.Contains("192.0.2.10") {
				t.Errorf("added address missing after Shrink of %q", host)
			}
			if ir.Contains("::1") {
				t.Errorf("Contains(::1) = true after Shrink of %q, want false", host)
			}
		})
	}
}

// Delete and metadata lookups must use the same stored address as Add.
func TestIPv4MappedAddressDeleteAndMetadata(t *testing.T) {
	for _, host := range []string{"::ffff:192.0.2.10", "::ffff:c000:20a"} {
		t.Run(host, func(t *testing.T) {
			ir := newTestRanger(t)

			if err := ir.AddHostWithMetadata(host, "mapped.example.com"); err != nil {
				t.Fatalf("AddHostWithMetadata(%q) returned unexpected error: %s", host, err)
			}
			if !ir.Contains(host) || !ir.Contains("192.0.2.10") {
				t.Errorf("mapped address %q missing after AddHostWithMetadata", host)
			}
			if ir.Contains("::1") {
				t.Errorf("Contains(::1) = true after AddHostWithMetadata(%q), want false", host)
			}
			if got := ir.Stats.IPS; got != 1 {
				t.Errorf("Stats.IPS after AddHostWithMetadata(%q) = %d, want 1", host, got)
			}
			if !ir.HasIP(host) {
				t.Errorf("HasIP(%q) = false after AddHostWithMetadata", host)
			}
			got, err := ir.GetHostsByIP(host)
			if err != nil {
				t.Fatalf("GetHostsByIP(%q) returned unexpected error: %s", host, err)
			}
			if len(got) != 1 || got[0] != "mapped.example.com" {
				t.Errorf("GetHostsByIP(%q) = %v, want [mapped.example.com]", host, got)
			}

			if err := ir.Delete(host); err != nil {
				t.Fatalf("Delete(%q) returned unexpected error: %s", host, err)
			}
			if ir.Contains(host) || ir.Contains("192.0.2.10") {
				t.Errorf("mapped address %q still contained after Delete", host)
			}
			if got := ir.Stats.IPS; got != 0 {
				t.Errorf("Stats.IPS after deleting %q = %d, want 0", host, got)
			}
		})
	}
}

// Ordinary IPv4, IPv6, and CIDR input must keep the same stored networks.
func TestOrdinaryAddressInputUnchanged(t *testing.T) {
	ir := newTestRanger(t)

	for _, host := range []string{"192.0.2.10", "2001:db8::1", "192.0.2.0/24", "2001:db8::/32"} {
		if err := ir.Add(host); err != nil {
			t.Fatalf("Add(%q) returned unexpected error: %s", host, err)
		}
	}
	if !ir.Contains("192.0.2.10") || !ir.Contains("2001:db8::1") {
		t.Fatal("ordinary addresses missing after Add")
	}
	if ir.Contains("::1") || ir.Contains("198.51.100.1") {
		t.Fatal("ordinary Add matched an address that was not added")
	}

	if err := ir.Shrink(); err != nil {
		t.Fatalf("Shrink returned unexpected error: %s", err)
	}
	if len(ir.CoalescedIPV4) != 1 || ir.CoalescedIPV4[0].String() != "192.0.2.0/24" {
		t.Errorf("CoalescedIPV4 = %v, want [192.0.2.0/24]", ir.CoalescedIPV4)
	}
	if len(ir.CoalescedIPV6) != 1 || ir.CoalescedIPV6[0].String() != "2001:db8::/32" {
		t.Errorf("CoalescedIPV6 = %v, want [2001:db8::/32]", ir.CoalescedIPV6)
	}
}
