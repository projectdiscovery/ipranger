package ipranger

import "testing"

// Deleting a network that was never added must not move the IP counter.
// cidranger's Remove returns (nil, nil) for a missing network, so the
// counter must only move when an entry was actually removed.
func TestStatsDeleteUnaddedNetwork(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	if err := ir.Delete("192.168.0.1"); err != nil {
		t.Fatalf("Delete returned unexpected error: %s", err)
	}
	if got := ir.Stats.IPS; got != 0 {
		t.Errorf("Stats.IPS after deleting a never-added IP = %d, want 0", got)
	}
}

// Deleting a network that overlaps an added one but was never added itself
// must not change the counter: the trie still holds every added address.
func TestStatsDeleteOverlappingUnaddedNetwork(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	if err := ir.Add("10.0.0.0/24"); err != nil {
		t.Fatalf("could not add network: %s", err)
	}
	if got := ir.Stats.IPS; got != 256 {
		t.Fatalf("setup: Stats.IPS after adding /24 = %d, want 256", got)
	}

	if err := ir.Delete("10.0.0.0/25"); err != nil {
		t.Fatalf("Delete returned unexpected error: %s", err)
	}
	if got := ir.Stats.IPS; got != 256 {
		t.Errorf("Stats.IPS after deleting an unadded /25 = %d, want 256", got)
	}
	if !ir.Contains("10.0.0.1") {
		t.Error("trie no longer contains an added IP after bogus delete")
	}
}

// A failed trie insert must not be counted. Adding the same network twice
// is rejected by Add's contains-check, so exercise the accounting through
// the public round-trip: add then delete must return the counter to zero.
func TestStatsAddDeleteRoundTrip(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	if err := ir.Add("192.168.0.0/24"); err != nil {
		t.Fatalf("could not add network: %s", err)
	}
	if got := ir.Stats.IPS; got != 256 {
		t.Fatalf("Stats.IPS after adding /24 = %d, want 256", got)
	}
	if err := ir.Delete("192.168.0.0/24"); err != nil {
		t.Fatalf("could not delete network: %s", err)
	}
	if got := ir.Stats.IPS; got != 0 {
		t.Errorf("Stats.IPS after add/delete round-trip = %d, want 0", got)
	}
}

// Add's contains-check only looks at the trie for a single IP, so adding a
// cidr the trie already holds reaches the insert again. The trie keeps one
// entry for it, so the counter must count its addresses once.
func TestStatsAddSameNetworkTwice(t *testing.T) {
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	defer func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	}()

	for _, hosts := range [][]string{
		{"10.0.0.0/24", "10.0.0.0/24"},
		{"192.168.0.1", "192.168.0.1/32"},
	} {
		if err := ir.Add(hosts[0]); err != nil {
			t.Fatalf("could not add %s: %s", hosts[0], err)
		}
		if err := ir.Add(hosts[1]); err == nil {
			t.Errorf("adding %s after %s returned no error", hosts[1], hosts[0])
		}
	}
	if got := ir.Stats.IPS; got != 257 {
		t.Errorf("Stats.IPS after adding each network twice = %d, want 257", got)
	}

	if err := ir.Delete("10.0.0.0/24"); err != nil {
		t.Fatalf("could not delete network: %s", err)
	}
	if err := ir.Delete("192.168.0.1"); err != nil {
		t.Fatalf("could not delete ip: %s", err)
	}
	if ir.Contains("10.0.0.1") || ir.Contains("192.168.0.1") {
		t.Fatal("trie still holds a deleted network")
	}
	if got := ir.Stats.IPS; got != 0 {
		t.Errorf("Stats.IPS after deleting every network = %d, want 0", got)
	}
}
