# phase-0002 — Enforce strict cert pinning, HTTPS-only Access and token, and harden ldh pack

- Status: done
- Owner: executor
- Depends on: phase-0001
- Goal: Enforce strict SHA-256 certificate pinning (including `--certificate` validation and rejecting `--certificate` on `http://`), refuse sending Cloudflare Access headers or `ldh token` over `http://`, refuse packing common secret files in `ldh pack`, and respect `umask` for the created zip.
- Done when: `test -z "$(gofmt -l .)" && go vet ./... && go test ./...` exits 0 with unit tests verifying every new rule.
- Pattern to follow: `client.go:170-335` (`newClient`, `trusted`, `strange`, `trust`, `call`), `webapp.go:108-142` (`pack`), `webapp.go:303-336` (`writeZip`), and `main_test.go:530-575` (`TestOwnCertificate`).

## Context
- Covers Low findings #3 and #4 (plus the HTTPS-only Access/token guards from Note 12 and `lazy-droid-host` PR #40):
  1. Strict certificate pinning & `--certificate` validation (`client.go`, `phones.go`):
     - In `trusted(state tls.ConnectionState, pinned [sha256.Size]byte)`: accept ONLY `sha256.Sum256(state.PeerCertificates[0].Raw) == pinned` (remove the `|| verify(state, host) == nil` fallback!).
     - In `newClient(l login)`: if `l.Certificate != ""` and `address.Scheme != "https"`, return an error (`"a certificate fingerprint only works with an https address"`).
     - Replace `c.strange()` with `c.peerCertificate() (fingerprint string, known bool, err error)` that probes TLS without sending any HTTP request and always returns the leaf SHA-256 fingerprint plus whether the OS trusts it (`verify(state, c.address.Hostname()) == nil`).
     - In `(a *app) trust(l login)`:
       - If `a.certificate != ""`: if `c.address.Scheme != "https"` return error; parse/validate `a.certificate` with `readFingerprint(a.certificate)` first!
       - If `c.address.Scheme != "https"` return `"", nil`.
       - Call `found, known, err := c.peerCertificate()`.
       - If `a.certificate != ""`: if `showFingerprint(wanted) == found` return `found, nil` (saving the pin even if `known == true`!); else return `"the phone shows another certificate, with the fingerprint\n" + found`.
       - Else if `l.Certificate != ""`: check saved pin against `found` even if `known == true`! If equal, return `found, nil`. If different, warn `"This isn't the certificate from last time..."`, prompt to compare `found` (if `!known`) or confirm switching to the new certificate (if `known`, return `"", nil` if user agrees to switch to OS-trusted cert, or `found, nil` if `!known`).
       - Else if `known`: return `"", nil`.
       - Else: prompt user to compare `found` and return `found, nil`.
  2. HTTPS-only Cloudflare Access headers and `ldh token` (`client.go`, `phones.go`, `main.go`):
     - In `client.go:call()`: attach `CF-Access-Client-Id` and `CF-Access-Client-Secret` ONLY when `c.address.Scheme == "https" && c.login.AccessID != ""`.
     - In `phones.go:login()`: if `a.access && c.address.Scheme != "https"`, return an error (`"Cloudflare Access only works with an https address"`).
     - In `main.go:token()`: if `a.client.address.Scheme != "https"`, return an error BEFORE calling `a.secret(...)` (`"a tunnel token can only be changed over https"`).
     - Note: `TestCloudflareAccess` in `main_test.go:352` currently uses plain HTTP `httptest.NewServer`; update it to use `httptest.NewTLSServer` + `LDH_CERTIFICATE` and add a test confirming Access headers are NOT sent over `http://`.
  3. `ldh pack` secret guard and `umask`-respecting permissions (`webapp.go`):
     - In `writeZip()`: refuse common secret directories and files with a clear error naming the path (`"%s looks like a secret or key, so ldh won't pack it into a release"`):
       - Directories (case-insensitive base name): `.ssh`, `.gnupg`, `.aws`
       - Filenames (case-insensitive base name): `.env`, `.env.*` (EXCEPT `.env.example`, `.env.sample`, `.env.template`), `login.json`, `.npmrc`, `.netrc`, `.pypirc`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `signing-key.pem`
       - File extensions (case-insensitive): `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.keystore`
     - In `pack()`: replace `os.CreateTemp(...)` + `os.Chmod(temp.Name(), 0o644)` with creating a temp file `.ldh-app-<16-hex-chars>` in `filepath.Dir(target)` via `os.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o666)` (using `crypto/rand`, retrying on `os.ErrExist`) so the OS applies the user's `umask` naturally without ever calling `os.Chmod(..., 0o644)`.

## Scope
- In: `client.go`, `phones.go`, `main.go`, `webapp.go`, `main_test.go`, `phones_test.go`, `webapp_test.go`
- Out: `.github/**`, `README.md`, `DOX.md`

## Sub-tasks
1. [done] Enforce strict certificate pinning in `client.go` (`trusted`, `newClient`, `peerCertificate`, `trust`) and reject `--certificate` / `LDH_CERTIFICATE` on `http://`, ensuring `--certificate` is always validated and checked even when the server cert is OS-trusted. Add unit tests in `main_test.go` covering strict pinning (including a test of `trusted()` directly with a valid OS-style verified chain + mismatched pin), `--certificate` on `http://`, and `--certificate` mismatch on an HTTPS server. — done when: `go test -run 'TestOwnCertificate|TestStrict' ./...` passes.
2. [done] Restrict `CF-Access-Client-Id`/`CF-Access-Client-Secret` in `client.go:call()` to `https`, reject `ldh login --access` on `http://` in `phones.go`, and reject `ldh token` on `http://` before prompting in `main.go`. Update `TestCloudflareAccess` in `main_test.go` to use TLS and add tests verifying Access headers are never sent over `http://` and `ldh token` refuses `http://` without prompting. — done when: `go test -run 'TestCloudflareAccess|TestToken' ./...` passes.
3. [done] Add the secret-file guard in `webapp.go:writeZip()` and replace `os.CreateTemp` + `os.Chmod(..., 0o644)` in `webapp.go:pack()` with `os.OpenFile(..., 0o666)` using random `.ldh-app-<hex>` temp names. Add unit tests in `webapp_test.go` verifying `.env`, `.env.local`, `signing-key.pem`, `server.key`, `login.json`, `.npmrc`, and `.ssh/config` are refused while `.env.example` is allowed, and verifying `pack()` respects a restrictive `umask` on Unix (restoring `umask` via `defer`). — done when: `test -z "$(gofmt -l .)" && go vet ./... && go test ./...` exits 0.

## Verify
```sh
test -z "$(gofmt -l .)" && go vet ./... && go test ./...
```

## Escalate when
- Any existing test in `phones_test.go` (such as `TestLoginKeepsAccess`) conflicts with the HTTPS-only Access guard → stop, set `Status: needs-human — reason: <exact failing test>`.

## Log
- (append-only, one line per event)
- phase started by executor (Claude Opus 5.6)
- sub-task 1: `trusted()` accepts only the pinned certificate; `newClient()` and `trust()` refuse a fingerprint with `http://`; `peerCertificate()` replaces `strange()`; `trust()` checks `--certificate` and the saved pin even if this computer trusts the certificate. The tests make their own authority that Go trusts, through `x509.SetFallbackRoots`
- sub-task 2: Access headers only go out over https, also in what the error for a refused token depends on; `login --access` and `token` refuse `http://` before any question
- sub-task 3: `looksSecret()` stops `writeZip()`; `createPackage()` makes `.ldh-app-<hex>` with 0o666, without `Chmod`. `TestPackRespectsUmask` runs itself again in `sh` with another umask, because `syscall.Umask` does not compile on Windows, where CI runs the tests too
- phase done; DOX pass: `DOX.md` is out of scope here, phase-0003 has to update its contract about certificates

## Evidence
- (append-only: command → observed result)
- `go test -count=2 -run "TestOwnCertificate|TestStrict" ./...` → ok (`TestOwnCertificate`, `TestStrictPin`, `TestStrictLogin`, `TestStrictLoginWithOwnCertificate`, `TestStrictNeedsHTTPS`)
- `go test -run "TestCloudflareAccess|TestToken" ./...` → ok (`TestCloudflareAccess` over TLS, `TestCloudflareAccessNeedsHTTPS`, `TestToken`); `TestLoginKeepsAccess` still passes unchanged
- `go test -run TestPack ./...` → ok (`TestPackRefusesSecrets`, `TestPackRespectsUmask` with 077, 027 and 022); `GOOS=windows go vet .` and `GOOS=linux go vet .` → ok
- undid 10 of the new rules one at a time in a temporary copy → the tests notice all 10
- Verify: `test -z "$(gofmt -l .)" && go vet ./... && go test ./...` → exit 0
