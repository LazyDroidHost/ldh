# phase-0003 — Pin CI and release workflows with govulncheck and attestations and update docs and DOX

- Status: done
- Owner: executor
- Depends on: phase-0001, phase-0002
- Goal: Pin GitHub Actions and Go version in `ci.yml` and `release.yml`, add `govulncheck` to `ci.yml` and build provenance attestations to `release.yml`, and update `README.md` and `DOX.md`.
- Done when: `ci.yml` and `release.yml` use 40-char SHA pins and `go-version-file: go.mod`, `ci.yml` runs `govulncheck`, `release.yml` attests `dist/*`, `README.md` and `DOX.md` are updated, and the Verify command exits 0.
- Pattern to follow: `.github/workflows/ci.yml:1-34`, `.github/workflows/release.yml:1-33`, `README.md:1-60`, and `DOX.md`.

## Context
- Exact verified commit SHAs (resolved 2026-12-31):
  - `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7`
  - `actions/setup-go@d8cbb8045d7f43706b9177cceb36c1f91a6644d5 # v7`
  - `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2`
- In `.github/workflows/ci.yml`:
  - Replace `go-version: stable` with `go-version-file: go.mod`.
  - Add a Linux step running `go run golang.org/x/vuln/cmd/govulncheck@latest ./...`.
- In `.github/workflows/release.yml`:
  - Replace `go-version: stable` with `go-version-file: go.mod`.
  - Add `id-token: write` and `attestations: write` under `permissions:` (alongside `contents: write`).
  - Add an `actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8 # v4.2.2` step with `subject-path: dist/*` right before `Publish the release`.
- In `README.md`: under Install, add a brief plain-language note showing how to check the download against `SHA256SUMS.txt` (before `xattr -d` on macOS).
- In `DOX.md`: update the security/design notes to match strict certificate pinning (previously said "only that certificate works, or one that the computer trusts"), full terminal ANSI + BiDi sanitization, `configFile()` error propagation (no `./ldh/` fallback), HTTPS-only Cloudflare Access headers and `ldh token`, and `ldh pack` secret guard + umask-respecting permissions.

- Planner decision after escalation: Option A approved — add `toolchain go1.27.5` to `go.mod` (keeping `go 1.26.0`) and use `go-version-file: go.mod` in both `.github/workflows/ci.yml` and `.github/workflows/release.yml`, so CI and releases pin patched Go `1.27.5` with zero `govulncheck` vulnerabilities while preserving Go 1.26 compatibility.

## Scope
- In: `go.mod`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `README.md`, `DOX.md`
- Out: `*.go`, `scripts/**`

## Sub-tasks
1. [done] Add `toolchain go1.27.5` to `go.mod`, and update `.github/workflows/ci.yml` and `.github/workflows/release.yml` with the exact 40-char Action SHAs from Context, `go-version-file: go.mod`, `govulncheck` in `ci.yml`, and `id-token: write` + `attestations: write` + `actions/attest-build-provenance` on `dist/*` in `release.yml`. — done when: `rg -n "uses:" .github/workflows/` shows only 40-char SHA pins, `rg -n "toolchain go1\.27\.5" go.mod` matches, and `rg -n "go-version-file|govulncheck|attest-build-provenance" .github/workflows/` matches all three.
2. [done] Update `README.md` (add `SHA256SUMS.txt` verification note under Install) and `DOX.md` (document strict pinning, terminal ANSI+BiDi sanitization, no `./ldh/` config fallback, HTTPS-only Access/`token`, and `ldh pack` secret guard + umask). — done when: `rg -n "SHA256SUMS" README.md` matches and `DOX.md` no longer claims OS-CA fallback overrides a pinned certificate.

## Verify
```sh
test -z "$(gofmt -l .)" && go vet ./... && go test ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./... && scripts/build.sh
```

## Escalate when
- `govulncheck` reports a vulnerability in `ldh-cli` → stop, set `Status: needs-human — reason: <govulncheck output>`.

## Log
- (append-only, one line per event)
- phase started by executor (Claude Opus 5.6)
- sub-task 1, partly: action SHAs, `govulncheck` step, attestation step and its permissions are in both workflows. `go-version: stable` is unchanged on purpose, until the question in Status is answered. Sub-task 2 is not started
- escalated: the Go version from go.mod has known security problems, and go.mod is not in Scope: In
- planner answered escalation: approved Option A (add `toolchain go1.27.5` to `go.mod`, added `go.mod` to Scope: In, use `go-version-file: go.mod` in both workflows); returned phase-0003 and sub-task 1 to todo
- phase continued by executor (Claude Opus 5.6) with option A
- sub-task 1: `toolchain go1.27.5` in go.mod, `go-version-file: go.mod` in both workflows; the rest was there already
- sub-task 2: README.md says how to check the download on each system, before the file is renamed; DOX.md has the new rules, and how the versions in the workflows are kept
- phase done; DOX pass: root DOX.md updated (contracts, work guidance, verification, Feature Map), no child docs

## Evidence
- (append-only: command → observed result)
- `git ls-remote` of the three actions → tags `v7`, `v7` and `v4.2.2` point to exactly the SHAs in Context
- `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` with the local Go 1.27.5 → "No vulnerabilities found.", exit 0
- the same with `GOTOOLCHAIN=go1.26.0` → "Your code is affected by 30 vulnerabilities from the Go standard library.", exit status 3 of govulncheck; for example GO-2026-4870 in crypto/tls through `client.go:427`
- the same with `GOTOOLCHAIN=go1.26.12` → "No vulnerabilities found."
- setup-go at the pinned SHA, `src/installer.ts:676-704` (`parseGoVersionFile`) → takes the `toolchain` line of go.mod, else the `go` line; `src/main.ts` then sets `GOTOOLCHAIN=local`, so Go doesn't move to a newer version by itself
- option A in a temporary copy (`go mod edit -toolchain=go1.27.5`) → `go mod tidy -diff` empty, `go vet`, `go test` ok, "No vulnerabilities found."
- Verify with the partial work and the local Go 1.27.5 → exit 0; this does not test the Go version of the workflows. Nothing ran on GitHub
- `rg -n "uses:" .github/workflows/` → 5 lines, all with a 40-character SHA; `toolchain go1.27.5` at go.mod:5; `go-version-file` at ci.yml:30 and release.yml:22, `govulncheck` at ci.yml:34, `attest-build-provenance` at release.yml:28; both files parse as YAML; `go mod tidy -diff` empty
- `govulncheck` with Go 1.27.5 and `GOTOOLCHAIN=local`, as setup-go sets it → "No vulnerabilities found."; `go vet` and `go test` with Go 1.26.12 and `GOTOOLCHAIN=local` → ok, so Go 1.26 still works
- the Mac command from README.md on a built file → "ldh-macos-arm64: OK", exit 0; after a change to the file → "FAILED", exit 1. The commands for Linux and Windows were not run
- `rg -n "SHA256SUMS" README.md` → lines 18, 23, 24, 28; `rg "or one that the computer trusts" DOX.md` → nothing
- Verify: the whole command → exit 0. Nothing ran on GitHub, so the attestation step is untested
