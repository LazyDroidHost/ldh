# phase-0001 — Sanitize terminal output and remove ./ldh/ config fallback

- Status: done
- Owner: executor
- Depends on: none
- Goal: Strip C0/C1 control characters and Unicode BiDi controls from all phone- and manifest-derived strings printed to the terminal (including secret prompts), and propagate `os.UserConfigDir()` errors instead of falling back to `./ldh/`.
- Done when: `test -z "$(gofmt -l .)" && go vet ./... && go test ./...` exits 0 with new unit tests verifying ANSI + BiDi sanitization across `logs`, `status`, `show`, `app-settings` secret prompts, `stats`, and errors, plus verifying no `./ldh/` fallback when `UserConfigDir` fails while `LDH_URL`/`LDH_SIGNING_KEY`/`--key` still work.
- Pattern to follow: `logs.go:48-56` (`printable`), `phones.go:40-43` (`hidden`), `client.go:60-65` (`configFile`), and `main_test.go:480-496` (`TestLogs`).

## Context
- Covers the first two Low findings in `security-assessment-report/12-ldh-cli.md`:
  1. Terminal escape & BiDi sanitization:
     - Extend `printable(text string)` in `logs.go` to strip C0/C1 controls (keeping `\n`) AND Unicode BiDi controls (`0x202A`..`0x202E`, `0x2066`..`0x2069`, `0x200E`, `0x200F`, `0x061C`).
     - Update `hidden(r rune)` in `phones.go` to also include `0x200E`, `0x200F`, `0x061C`.
     - Add `oneLine(text string) string` (applies `printable` and replaces `\n` with `' '`, collapsing/stripping `\r` since `< ' '` already strips `\r`) for single-line outputs: `one.Label` in `a.secret(oneLine(one.Label) + ": ")` (`appsettings.go:52`), `app-settings` table cells (`one.Name`, `value`, `about`, `site.AppSettings.Version`), `apiError.Error()` (`client.go:371, 413`), `status` fields (`s.Phone.Model`, `s.Phone.Android`, `s.App.Version`, `s.App.Update.Available`, `s.Domain.State`, `s.Domain.Problem`, `site.label()`, `site.Live`, `address.URL`), `troubles`/`warn` (`site.Name`, `site.Available`, `site.Problems`, `site.warning()`), `print` (`site` fields, `certificate` names, `gitServer` names, `program.State`/`Signer`, `site.title(v)`), `certificates` & `gitServers` outputs, `stats` & `needs` outputs (`title`, `one.Name`, `entry.Name`, `name`), `finish`/`rollback`/`update`/`login` outputs, and `confirm(...)` questions.
     - Keep `--json` raw output (`a.raw(...)`, `a.rawPart(...)`, `printLog` `--json` branch) untouched so JSON stays machine-readable.
  2. Remove `./ldh/` fallback (`client.go:60-65`, `webapp.go:351-356`, `main.go:118`):
     - Change `configFile() (string, error)` to return `filepath.Join(dir, "ldh", "login.json"), nil` or `"", fmt.Errorf("can't find the folder for settings: %w", err)` — never falling back to `"."`.
     - On `app`, add an optional `configDir func() (string, error)` (defaulting to `os.UserConfigDir` when nil, so tests can inject a failing `configDir` cleanly without mutating global env vars!). Keep `a.config` for existing tests: add `(a *app) configPath() (string, error)` which returns `a.config, nil` if `a.config != ""`, else resolves via `a.configDir` (or `os.UserConfigDir`).
     - In `main()`, leave `a.config = ""` so `configPath()` is called lazily ONLY when a command needs saved phones or the default signing-key path. Update `(a *app) keyFile() (string, error)` to return `a.key, nil` when `a.key != ""`, else derive from `a.configPath()`.
     - Update all callers of `a.config` (`connect`, `login`, `phones`, `use`, `rename`, `logout`) and `a.keyFile()` (`newKey`, `readKey`) to handle the returned error.
     - Result: `LDH_URL`+`LDH_KEY` commands, `LDH_SIGNING_KEY` `sign`, and `--key` `new-key`/`sign` all work when `UserConfigDir` fails, whereas `login`/`phones`/`new-key` (default path) fail cleanly without ever touching `./ldh/`.

## Scope
- In: `logs.go`, `phones.go`, `appsettings.go`, `main.go`, `client.go`, `stats.go`, `webapp.go`, `main_test.go`, `phones_test.go`, `webapp_test.go`
- Out: `.github/**`, `README.md`, `DOX.md`

## Sub-tasks
1. [done] Update `printable()` in `logs.go` to also strip Unicode BiDi controls (`0x202A..0x202E`, `0x2066..0x2069`, `0x200E`, `0x200F`, `0x061C`), add `oneLine()`, update `hidden()` in `phones.go`, and sanitize every non-`--json` phone/manifest string across `appsettings.go`, `main.go`, `client.go`, `stats.go`, and `phones.go` (including `one.Label` in secret prompts, errors, problems, warnings, tables, and confirmations). — done when: unit tests verify ANSI escapes and BiDi overrides are stripped from `logs`, `status`/`problems`, `app-settings` table + secret prompt, `stats`, and `apiError`, while `--json` stays untouched.
2. [done] Replace `configFile()`'s `"."` fallback with error propagation via `configPath() (string, error)` and `keyFile() (string, error)` using lazy resolution (and injectable `configDir func() (string, error)` on `app`), updating `main.go`, `client.go`, `phones.go`, and `webapp.go`. Add unit tests proving that when `configDir` returns an error: (a) `status` with `LDH_URL`/`LDH_KEY`, `new-key --key`, and `sign` with `LDH_SIGNING_KEY` succeed without creating `./ldh/`; (b) `phones`, `login`, `new-key` (no `--key`), and `sign` (no `--key`/`LDH_SIGNING_KEY`) fail with an error and do not create `./ldh/`. — done when: `test -z "$(gofmt -l .)" && go vet ./... && go test ./...` exits 0.

## Verify
```sh
test -z "$(gofmt -l .)" && go vet ./... && go test ./...
```

## Escalate when
- Any existing test in `main_test.go`, `phones_test.go`, `webapp_test.go`, or `examples_test.go` fails because of an unexpected format change from `oneLine()` → stop, set `Status: needs-human — reason: <exact failing test and diff>`.

## Log
- (append-only, one line per event)
- phase started by executor (Claude Opus 5.6)
- sub-task 1: `printable()` now uses `hidden()` (with U+200E, U+200F, U+061C added); new `oneLine()`; every phone and manifest text outside `--json` goes through one of them, in part inside display-only helpers (`or`, `orNothing`, `label`, `title`, `warning`, `apiError.Error`, `confirm`), and `main()` passes every error through `printable()`
- sub-task 2: `configFile()` is gone, its content is in `(a *app) configPath() (string, error)` without the `"."` fallback; new `savedPhones()` for the six commands about saved phones; `keyFile()` returns an error; `app.configDir` for tests
- phase done; DOX pass: no feature moved between files, and `DOX.md` is out of scope here (phase-0003 updates it)

## Evidence
- (append-only: command → observed result)
- `go vet ./... && go test ./...` → ok, with new `TestPrintable`, `TestTamesTheTerminal`, `TestTamesTheAnswerThatSaysNo`, `TestJSONStaysAsItIs`, and a new check in `TestPackFindsMistakes`
- removed each of the 68 `oneLine`/`printable` calls in turn in a temporary copy → the tests notice 58; the other 10 are rare error texts, places covered twice, and `main()` itself
- new `TestNoFolderForSettings` (also with planted files in `./ldh/`) and `TestFolderForSettings` → pass
- the built program with `env -i` in an empty folder: `phones`, `status`, `login`, `new-key` and `sign` → `can't find the folder for settings: $HOME is not defined`; `new-key --key`, `sign --key` and `sign` with `LDH_SIGNING_KEY` → work; `status` with `LDH_URL` goes on to the network; no `./ldh/` afterwards
- `GOOS=windows go vet .` and `GOOS=linux go vet .` → ok
- Verify: `test -z "$(gofmt -l .)" && go vet ./... && go test ./...` → exit 0
