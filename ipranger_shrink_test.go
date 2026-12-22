package ipranger

import "testing"

// Shrink must keep networks that were added with Add. Add stores them in the
// trie only, not in Hosts, so rebuilding from Hosts used to drop them.
func TestShrinkKeepsNetworksAddedWithAdd(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	for _, n := range []string{"10.0.0.0/24", "10.0.1.0/24", "192.168.5.5", "2001:db8::/32"} {
		if err := ir.Add(n); err != nil {
			t.Fatalf("could not add %s: %s", n, err)
		}
	}
	if err := ir.Shrink(); err != nil {
		t.Fatalf("Shrink returned unexpected error: %s", err)
	}
	for _, ip := range []string{"10.0.0.5", "10.0.1.5", "192.168.5.5", "2001:db8::1"} {
		if !ir.Contains(ip) {
			t.Errorf("%s is no longer contained after Shrink", ip)
		}
	}
	if len(ir.CoalescedIPV4) != 2 {
		t.Errorf("CoalescedIPV4 = %v, want 2 networks", ir.CoalescedIPV4)
	}
	if len(ir.CoalescedIPV6) != 1 {
		t.Errorf("CoalescedIPV6 = %v, want 1 network", ir.CoalescedIPV6)
	}
}

// Shrink must not bring back a network that was removed with Delete.
// Delete leaves the Hosts entry written by AddHostWithMetadata in place.
func TestShrinkDoesNotRestoreDeletedNetwork(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	if err := ir.AddHostWithMetadata("10.0.0.1", "h1"); err != nil {
		t.Fatalf("could not add host: %s", err)
	}
	if err := ir.Delete("10.0.0.1"); err != nil {
		t.Fatalf("could not delete host: %s", err)
	}
	if ir.Contains("10.0.0.1") {
		t.Fatal("setup: 10.0.0.1 still contained after Delete")
	}
	if err := ir.Shrink(); err != nil {
		t.Fatalf("Shrink returned unexpected error: %s", err)
	}
	if ir.Contains("10.0.0.1") {
		t.Error("deleted 10.0.0.1 is contained again after Shrink")
	}
}

// Shrink still coalesces networks recorded through AddHostWithMetadata.
func TestShrinkCoalescesMetadataNetworks(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	for _, n := range []string{"10.1.0.0/24", "10.1.1.0/24"} {
		if err := ir.AddHostWithMetadata(n, "h"); err != nil {
			t.Fatalf("could not add %s: %s", n, err)
		}
	}
	if err := ir.Shrink(); err != nil {
		t.Fatalf("Shrink returned unexpected error: %s", err)
	}
	if got := ir.Stats.IPS; got != 512 {
		t.Errorf("Stats.IPS = %d after Shrink, want 512", got)
	}
	if len(ir.CoalescedIPV4) != 1 || ir.CoalescedIPV4[0].String() != "10.1.0.0/23" {
		t.Errorf("CoalescedIPV4 = %v, want [10.1.0.0/23]", ir.CoalescedIPV4)
	}
	if !ir.Contains("10.1.0.9") || !ir.Contains("10.1.1.9") {
		t.Error("coalesced networks lost addresses after Shrink")
	}
}
