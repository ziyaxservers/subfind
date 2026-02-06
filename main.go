// subfind - passive subdomain enumeration from public data sources.
//
// Only enumerate domains you own or are authorised to assess.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"subfind/resolve"
	"subfind/sources"
)

func main() {
	var (
		srcList   = flag.String("sources", "crtsh,hackertarget,certspotter,anubis,otx", "comma-separated sources")
		doResolve = flag.Bool("resolve", false, "resolve names and keep only live ones")
		workers   = flag.Int("workers", 32, "concurrent DNS resolvers")
		timeout   = flag.Duration("timeout", 25*time.Second, "per-source HTTP timeout")
		match     = flag.String("match", "", "keep only names containing this substring")
		jsonOut   = flag.Bool("json", false, "JSON output")
	)
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: subfind [options] <domain>")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 {
		flag.Usage()
		os.Exit(2)
	}
	domain := strings.ToLower(strings.TrimSuffix(flag.Arg(0), "."))
	names := strings.Split(*srcList, ",")

	fmt.Fprintf(os.Stderr, "[*] %s: querying %d source(s)\n", domain, len(names))
	merged, results := sources.Enumerate(domain, names, *timeout)
	for _, r := range results {
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "    %-13s error (%v)\n", r.Source, r.Err)
		} else {
			fmt.Fprintf(os.Stderr, "    %-13s %d names\n", r.Source, len(r.Names))
		}
	}

	subs := make([]string, 0, len(merged))
	for n := range merged {
		if *match != "" && !strings.Contains(n, *match) {
			continue
		}
		subs = append(subs, n)
	}
	sort.Strings(subs)

	var records []resolve.Record
	if *doResolve {
		wild := resolve.WildcardIPs(domain, *timeout)
		if len(wild) > 0 {
			fmt.Fprintf(os.Stderr, "[!] wildcard DNS detected; filtering\n")
		}
		for _, rec := range resolve.Many(subs, *workers, 5*time.Second) {
			if len(rec.IPs) == 0 || subsetOf(rec.IPs, wild) {
				continue
			}
			records = append(records, rec)
		}
	} else {
		for _, n := range subs {
			records = append(records, resolve.Record{Name: n})
		}
	}

	fmt.Fprintf(os.Stderr, "[+] %d unique subdomain(s)\n", len(records))
	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{"domain": domain, "results": records})
		return
	}
	for _, rec := range records {
		if len(rec.IPs) > 0 {
			fmt.Printf("%s\t%s\n", rec.Name, strings.Join(rec.IPs, ","))
		} else {
			fmt.Println(rec.Name)
		}
	}
}

func subsetOf(ips []string, set map[string]struct{}) bool {
	if len(set) == 0 {
		return false
	}
	for _, ip := range ips {
		if _, ok := set[ip]; !ok {
			return false
		}
	}
	return true
}
