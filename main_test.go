package main

import "testing"

func TestSubsetOf(t *testing.T) {
	set := map[string]struct{}{"1.1.1.1": {}, "2.2.2.2": {}}

	if !subsetOf([]string{"1.1.1.1"}, set) {
		t.Error("1.1.1.1 should be a subset")
	}
	if !subsetOf([]string{"1.1.1.1", "2.2.2.2"}, set) {
		t.Error("both IPs should be a subset")
	}
	if subsetOf([]string{"1.1.1.1", "9.9.9.9"}, set) {
		t.Error("a non-member makes it not a subset")
	}
	if subsetOf([]string{"1.1.1.1"}, map[string]struct{}{}) {
		t.Error("empty set should return false (no wildcard filtering)")
	}
}
