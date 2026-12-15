// Package resolve performs concurrent DNS resolution and wildcard-DNS filtering.
package resolve

import (
	"context"
	"math/rand"
	"net"
	"sort"
	"sync"
	"time"
)

// Record is a name with its resolved IPs.
type Record struct {
	Name string   `json:"name"`
	IPs  []string `json:"ips,omitempty"`
}

func lookup(ctx context.Context, name string) []string {
	var r net.Resolver
	addrs, err := r.LookupHost(ctx, name)
	if err != nil {
		return nil
	}
	sort.Strings(addrs)
	return addrs
}

// WildcardIPs returns the IPs a random, almost-certainly-nonexistent subdomain
// resolves to, so callers can drop names that only match wildcard DNS.
func WildcardIPs(domain string, timeout time.Duration) map[string]struct{} {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	junk := randLabel() + "." + domain
	set := map[string]struct{}{}
	for _, ip := range lookup(ctx, junk) {
		set[ip] = struct{}{}
	}
	return set
}

// Many resolves names concurrently (up to workers at a time).
func Many(names []string, workers int, timeout time.Duration) []Record {
	type job struct{ name string }
	jobs := make(chan job)
	out := make([]Record, len(names))
	idx := map[string]int{}
	for i, n := range names {
		idx[n] = i
		out[i] = Record{Name: n}
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				ctx, cancel := context.WithTimeout(context.Background(), timeout)
				ips := lookup(ctx, j.name)
				cancel()
				mu.Lock()
				out[idx[j.name]].IPs = ips
				mu.Unlock()
			}
		}()
	}
	for _, n := range names {
		jobs <- job{n}
	}
	close(jobs)
	wg.Wait()
	return out
}

var seededRand = rand.New(rand.NewSource(time.Now().UnixNano()))

func randLabel() string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, 16)
	for i := range b {
		b[i] = letters[seededRand.Intn(len(letters))]
	}
	return string(b)
}
