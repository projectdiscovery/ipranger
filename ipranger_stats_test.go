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
