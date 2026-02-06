// Package sources enumerates subdomains from free passive-DNS data providers.
package sources

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Result is what one source returns.
type Result struct {
	Source string
	Names  map[string]struct{}
	Err    error
}

// Source fetches subdomains of domain.
type Source func(client *http.Client, domain string) (map[string]struct{}, error)

// Registry of named sources.
var Registry = map[string]Source{
	"crtsh":        crtsh,
	"hackertarget": hackertarget,
	"certspotter":  certspotter,
	"anubis":       anubis,
	"otx":          otx,
}

var hostRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func normalise(name, domain string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimPrefix(name, "*.")
	name = strings.TrimSuffix(name, ".")
	if name != domain && !strings.HasSuffix(name, "."+domain) {
		return "", false
	}
	return name, hostRe.MatchString(name)
}

func get(client *http.Client, url string) ([]byte, error) {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "subfind/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 20<<20))
}

func crtsh(client *http.Client, domain string) (map[string]struct{}, error) {
	body, err := get(client, "https://crt.sh/?q=%25."+domain+"&output=json")
	if err != nil {
		return nil, err
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			if h, ok := normalise(n, domain); ok {
				out[h] = struct{}{}
			}
		}
	}
	return out, nil
}

func hackertarget(client *http.Client, domain string) (map[string]struct{}, error) {
	body, err := get(client, "https://api.hackertarget.com/hostsearch/?q="+domain)
	if err != nil {
		return nil, err
	}
	text := string(body)
	if strings.Contains(text, "API count exceeded") || strings.HasPrefix(text, "error") {
		return nil, fmt.Errorf("%s", strings.TrimSpace(text))
	}
	out := map[string]struct{}{}
	for _, line := range strings.Split(text, "\n") {
		host := strings.SplitN(line, ",", 2)[0]
		if h, ok := normalise(host, domain); ok {
			out[h] = struct{}{}
		}
	}
	return out, nil
}

func certspotter(client *http.Client, domain string) (map[string]struct{}, error) {
	url := "https://api.certspotter.com/v1/issuances?domain=" + domain +
		"&include_subdomains=true&expand=dns_names"
	body, err := get(client, url)
	if err != nil {
		return nil, err
	}
	var rows []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, r := range rows {
		for _, n := range r.DNSNames {
			if h, ok := normalise(n, domain); ok {
				out[h] = struct{}{}
			}
		}
	}
	return out, nil
}

func anubis(client *http.Client, domain string) (map[string]struct{}, error) {
	body, err := get(client, "https://jldc.me/anubis/subdomains/"+domain)
	if err != nil {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(body, &names); err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, n := range names {
		if h, ok := normalise(n, domain); ok {
			out[h] = struct{}{}
		}
	}
	return out, nil
}

func otx(client *http.Client, domain string) (map[string]struct{}, error) {
	body, err := get(client, "https://otx.alienvault.com/api/v1/indicators/domain/"+domain+"/passive_dns")
	if err != nil {
		return nil, err
	}
	return parseOTX(body, domain)
}

// parseOTX extracts hostnames from an AlienVault OTX passive_dns response.
func parseOTX(body []byte, domain string) (map[string]struct{}, error) {
	var payload struct {
		PassiveDNS []struct {
			Hostname string `json:"hostname"`
		} `json:"passive_dns"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, err
	}
	out := map[string]struct{}{}
	for _, r := range payload.PassiveDNS {
		if h, ok := normalise(r.Hostname, domain); ok {
			out[h] = struct{}{}
		}
	}
	return out, nil
}

// Enumerate runs the named sources concurrently and merges their results.
// The returned map records which sources reported each name.
func Enumerate(domain string, names []string, timeout time.Duration) (map[string][]string, []Result) {
	client := &http.Client{Timeout: timeout}
	var wg sync.WaitGroup
	ch := make(chan Result, len(names))

	for _, name := range names {
		src, ok := Registry[name]
		if !ok {
			ch <- Result{Source: name, Err: fmt.Errorf("unknown source")}
			continue
		}
		wg.Add(1)
		go func(name string, src Source) {
			defer wg.Done()
			found, err := src(client, domain)
			ch <- Result{Source: name, Names: found, Err: err}
		}(name, src)
	}

	go func() { wg.Wait(); close(ch) }()

	merged := map[string][]string{}
	var results []Result
	for r := range ch {
		results = append(results, r)
		for n := range r.Names {
			merged[n] = append(merged[n], r.Source)
		}
	}
	return merged, results
}
