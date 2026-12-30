package ipranger

import (
	"fmt"
	"slices"
	"sync"
	"testing"
)

func newTestRanger(t *testing.T) *IPRanger {
	t.Helper()
	ir, err := New()
	if err != nil {
		t.Fatalf("could not create ipranger: %s", err)
	}
	t.Cleanup(func() {
		if err := ir.Close(); err != nil {
			t.Errorf("could not close ipranger: %s", err)
		}
	})
	return ir
}

// Every distinct hostname of an IP is kept, also when it is part of another
// one. All orders of all three-name combinations are checked, since whether a
// name was dropped depended on which names were stored before it.
func TestAddHostWithMetadataKeepsEveryHostname(t *testing.T) {
	names := []string{"example.com", "www.example.com", "example.com.br", "other.com", "example.com:80", "example.com:8080"}
	ir := newTestRanger(t)

	n := 0
	for _, a := range names {
		for _, b := range names {
			for _, c := range names {
				ip := fmt.Sprintf("10.0.%d.%d", n/256, n%256)
				n++
				var want []string
				for _, name := range []string{a, b, c} {
					if err := ir.AddHostWithMetadata(ip, name); err != nil {
						t.Fatalf("could not add %s: %s", name, err)
					}
					if !slices.Contains(want, name) {
						want = append(want, name)
					}
				}
				got, err := ir.GetHostsByIP(ip)
				if err != nil {
					t.Fatalf("could not get hosts: %s", err)
				}
				if !slices.Equal(got, want) {
					t.Errorf("adding %s, %s, %s: got %v, want %v", a, b, c, got, want)
				}
			}
		}
	}
}

// Callers add the hostnames of one IP concurrently; none may be lost.
func TestAddHostWithMetadataConcurrent(t *testing.T) {
	const hosts = 50
	ir := newTestRanger(t)

	var wg sync.WaitGroup
	for i := range hosts {
		wg.Go(func() {
			if err := ir.AddHostWithMetadata("192.0.2.1", fmt.Sprintf("host-%d.example.com", i)); err != nil {
				t.Errorf("could not add host %d: %s", i, err)
			}
		})
	}
	wg.Wait()

	got, err := ir.GetHostsByIP("192.0.2.1")
	if err != nil {
		t.Fatalf("could not get hosts: %s", err)
	}
	if len(got) != hosts {
		t.Errorf("got %d of %d hostnames", len(got), hosts)
	}
	if ir.Stats.Hosts != hosts {
		t.Errorf("Stats.Hosts = %d, want %d", ir.Stats.Hosts, hosts)
	}
}

// An empty hostname adds nothing to the names an IP already has.
func TestAddHostWithMetadataIgnoresEmptyName(t *testing.T) {
	ir := newTestRanger(t)
	want := []string{"a.example.com", "b.example.com"}
	for _, name := range []string{want[0], "", want[1], ""} {
		if err := ir.AddHostWithMetadata("192.0.2.1", name); err != nil {
			t.Fatalf("could not add %q: %s", name, err)
		}
	}
	got, err := ir.GetHostsByIP("192.0.2.1")
	if err != nil {
		t.Fatalf("could not get hosts: %s", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// An IP first added with an empty hostname gets no empty entry in front of
// the names added after it, and the empty one is not counted as a host.
func TestAddHostWithMetadataEmptyNameFirst(t *testing.T) {
	ir := newTestRanger(t)
	want := []string{"a.example.com", "b.example.com"}
	for _, name := range []string{"", want[0], "", want[1]} {
		if err := ir.AddHostWithMetadata("192.0.2.1", name); err != nil {
			t.Fatalf("could not add %q: %s", name, err)
		}
	}
	got, err := ir.GetHostsByIP("192.0.2.1")
	if err != nil {
		t.Fatalf("could not get hosts: %s", err)
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if ir.Stats.Hosts != uint64(len(want)) {
		t.Errorf("Stats.Hosts = %d, want %d", ir.Stats.Hosts, len(want))
	}
}

// An IP added with only an empty hostname has no hostnames, so
// GetHostsByIP returns the IP itself, not one empty hostname.
func TestGetHostsByIPWithOnlyEmptyName(t *testing.T) {
	ir := newTestRanger(t)
	if err := ir.AddHostWithMetadata("192.0.2.1", ""); err != nil {
		t.Fatalf("could not add IP: %s", err)
	}
	got, err := ir.GetHostsByIP("192.0.2.1")
	if err != nil {
		t.Fatalf("could not get hosts: %s", err)
	}
	if want := []string{"192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A CIDR added with Add is contained, like an IP in it is.
func TestContainsAddedCIDR(t *testing.T) {
	ir := newTestRanger(t)
	if err := ir.Add("10.0.0.0/24"); err != nil {
		t.Fatalf("could not add CIDR: %s", err)
	}
	if !ir.Contains("10.0.0.0/24") {
		t.Error("added CIDR is not contained")
	}
	if ir.Contains("10.0.1.0/24") {
		t.Error("CIDR that was not added is contained")
	}
}
