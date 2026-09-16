# subfind

Passive subdomain enumeration from public data sources. Written in Go.

## Features

- concurrent queries to crt.sh, hackertarget, certspotter, anubis, otx
- `-match` substring filter on results
- optional DNS resolution with wildcard-DNS filtering
- split into `sources` and `resolve` packages; standard library only

## Build

```
go build -o subfind .
```

## Usage

```
./subfind example.com
./subfind -resolve -json example.com
./subfind -sources crtsh,certspotter,otx example.com
./subfind -match api example.com
```

## Requirements

Go 1.21+.

## Tests

```
go test ./...
```

CI runs `go vet`, `go build` and `go test` on every push and pull request.

## Scope / ethics

A security tool — only use it against systems you own or are explicitly authorised to test.

## Credits & license

Reworked from [tomnomnom/assetfinder](https://github.com/tomnomnom/assetfinder) by Tom Hudson,
used under the MIT License (kept in `LICENSE`). This version is a substantial
rewrite — restructured into multiple files/packages with new features — and significant
new code is Copyright (c) 2026, released under the same MIT License.
