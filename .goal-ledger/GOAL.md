# GOAL — Fix all Low security findings in ldh-cli

## Goal
- Goal ID: 20261231-cli-low-hardening
- Outcome: Mitigate all 5 Low security findings in `ldh-cli` across terminal escape and BiDi sanitization, removing the `./ldh/` config fallback, strict certificate pinning plus HTTPS-only Access/token guards, `ldh pack` secret guard and umask permissions, and CI/release supply-chain hardening.
- Done when: `test -z "$(gofmt -l .)" && go vet ./... && go test ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./... && scripts/build.sh` passes with unit tests covering all new guards, workflows are pinned with attestations and `govulncheck`, and `README.md` and `DOX.md` are updated.
- Goal status: completed
- Goal status meaning: drafting | approved | executing | blocked-on-human | in-review | awaiting-acceptance | completed | abandoned
- Last completed phase: phase-0003

## Execution
- Execution mode: delegated
- Planner tier: Antigravity (planner)
- Executor tier: Claude Opus High via herdr-subagent
- Full verification: test -z "$(gofmt -l .)" && go vet ./... && go test ./... && go run golang.org/x/vuln/cmd/govulncheck@latest ./... && scripts/build.sh

## Git
- Repository: yes
- Strategy: isolated-branch
- Starting branch: main
- Work branch: goal/20261231-cli-low-hardening
- Baseline commit: a26a709dd07b1bae6a47578c5a4e896dc09acab3
- Starting upstream at start: origin/main@a26a709dd07b1bae6a47578c5a4e896dc09acab3
- Work upstream at start: none

## Phases
- [done] phase-0001 — Sanitize terminal output and remove ./ldh/ config fallback
- [done] phase-0002 — Enforce strict cert pinning, HTTPS-only Access and token, and harden ldh pack
- [done] phase-0003 — Pin CI and release workflows with govulncheck and attestations and update docs and DOX

## Handoff
- Current position: completed
- Next role: planner
- Next action: none
- Last verified evidence: Gate D Full verification passed (gofmt, go vet, go test, govulncheck, scripts/build.sh — 0 vulnerabilities)
- Blockers: none

## Review
- Reviewed by: Antigravity (planner)
- Verification result: PASS — Full verification exited 0 (go test ok 0.606s, govulncheck 0 vulnerabilities, scripts/build.sh succeeded, Windows/Linux test compile ok) and validate_goal_ledger.py passed with 0 errors
- Diff reviewed: a26a709dd07b1bae6a47578c5a4e896dc09acab3..c0fc3d3 read in full across all 3 phases (19 files, zero scope drift)
- Findings: none

## Log
- created ledger with 3 phases
- user approved Gates A-C; created isolated branch goal/20261231-cli-low-hardening from main (a26a709dd07b1bae6a47578c5a4e896dc09acab3)
- delegated phase-0001 to executor (Claude Opus High via herdr-subagent)
- phase-0001 done by executor; verification passed
- planner reviewed phase-0001 diff and re-ran Verify; accepted phase-0001 and delegated phase-0002
- phase-0002 done by executor; verification passed
- planner reviewed phase-0002 diff and re-ran Verify (+ Windows/Linux compile check); accepted phase-0002 and delegated phase-0003
- phase-0003 escalated by executor: `go-version-file: go.mod` would build with Go 1.26.0, which has known security problems
- planner approved Option A (add `toolchain go1.27.5` to `go.mod`, use `go-version-file: go.mod`) and re-delegated phase-0003
- phase-0003 done by executor; verification passed
- Gate D passed clean; Goal status set to awaiting-acceptance
- user accepted result and chose squash; squashed goal branch onto baseline a26a709dd07b1bae6a47578c5a4e896dc09acab3 with completed ledger retained
