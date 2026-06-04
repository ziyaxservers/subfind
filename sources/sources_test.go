package sources

import (
	"net/http"
	"testing"
	"time"
)

func TestNormalise(t *testing.T) {
	cases := []struct {
		in, domain, want string
		ok               bool
	}{
		{"WWW.Example.com.", "example.com", "www.example.com", true},
		{"*.api.example.com", "example.com", "api.example.com", true},
		{"example.com", "example.com", "example.com", true},
		{"evil.com", "example.com", "", false},
		{"notexample.com", "example.com", "", false},
		{"bad_.-.example.com", "example.com", "", false},
	}
	for _, c := range cases {
		got, ok := normalise(c.in, c.domain)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("normalise(%q,%q) = %q,%v want %q,%v", c.in, c.domain, got, ok, c.want, c.ok)
		}
	}
}

func TestParseOTX(t *testing.T) {
	body := []byte(`{"passive_dns":[
		{"hostname":"a.example.com"},
		{"hostname":"b.example.com"},
		{"hostname":"evil.com"}
	]}`)
	out, err := parseOTX(body, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("want 2 names got %d", len(out))
	}
	if _, ok := out["a.example.com"]; !ok {
		t.Error("missing a.example.com")
	}
	if _, ok := out["evil.com"]; ok {
		t.Error("evil.com should have been dropped")
	}
}

func TestEnumerateMergesAndReportsUnknown(t *testing.T) {
	Registry["faketest"] = func(c *http.Client, d string) (map[string]struct{}, error) {
		return map[string]struct{}{"a.example.com": {}}, nil
	}
	defer delete(Registry, "faketest")

	merged, results := Enumerate("example.com", []string{"faketest", "nope"}, time.Second)
	if srcs, ok := merged["a.example.com"]; !ok || len(srcs) == 0 {
		t.Error("expected merged result from faketest source")
	}
	var sawUnknown bool
	for _, r := range results {
		if r.Source == "nope" && r.Err != nil {
			sawUnknown = true
		}
	}
	if !sawUnknown {
		t.Error("expected an error result for the unknown source")
	}
}
