package hostagent

import "testing"

// The guard exists to stop an operator from cutting their own address off a
// port they just restricted. It must not stop every edit, and it must name the
// one address and port at stake.
func TestManagementLoss(t *testing.T) {
	active := map[string]PortRestriction{
		"r1": {ID: "r1", Port: 3306, Protocol: "tcp", AllowedSources: []string{"10.0.0.0/8", "192.168.0.0/16"}},
	}
	both := []string{"27.222.198.116/32", "43.199.117.44/32"}

	entry, port, proto := managementLoss(active, both, []string{"27.222.198.116/32"})
	if entry != "43.199.117.44/32" || port != 3306 || proto != "tcp" {
		t.Fatalf("want the removed address and port named, got %q %d %q", entry, port, proto)
	}

	// Still covered by a wider remaining entry: nothing is lost.
	if e, _, _ := managementLoss(active, both, []string{"27.222.198.116/32", "43.199.117.0/24"}); e != "" {
		t.Fatalf("a wider replacement keeps access; want no warning, got %q", e)
	}

	// Already admitted by the restriction itself: removing it costs nothing.
	inside := map[string]PortRestriction{
		"r2": {ID: "r2", Port: 22, Protocol: "tcp", AllowedSources: []string{"27.222.198.0/24"}},
	}
	if e, _, _ := managementLoss(inside, both, []string{"43.199.117.44/32"}); e != "" {
		t.Fatalf("address is already allowed on the port; want no warning, got %q", e)
	}

	// No restriction at all: any edit is fine.
	if e, _, _ := managementLoss(map[string]PortRestriction{}, both, nil); e != "" {
		t.Fatalf("no active restriction; want no warning, got %q", e)
	}

	// Order must be deterministic when several restrictions exist.
	many := map[string]PortRestriction{
		"b": {ID: "b", Port: 8080, Protocol: "tcp", AllowedSources: []string{"10.0.0.0/8"}},
		"a": {ID: "a", Port: 3306, Protocol: "tcp", AllowedSources: []string{"10.0.0.0/8"}},
	}
	first, _, _ := managementLoss(many, both, []string{"27.222.198.116/32"})
	for i := 0; i < 20; i++ {
		if again, _, _ := managementLoss(many, both, []string{"27.222.198.116/32"}); again != first {
			t.Fatalf("non-deterministic result: %q vs %q", first, again)
		}
	}
}
