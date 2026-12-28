# cli

## Purpose
`ldh`, the command line client for the API of the app's admin page.

## Ownership
Owns everything under `cli/`. The API is owned by `../app/`, and described in `../docs/API.md`.

## Local Contracts
- One file to download, nothing else to install. Only Go's standard library, and `golang.org/x/term` to hide what is typed.
- The key and the Access secret never show up on the screen, in program arguments, or in error messages. The login file is only for its owner.
- The key never follows a redirect: Cloudflare Access redirects to another server.
- Older and newer apps have to work with it. A command that an older app doesn't know says so. Read only the fields you need, and leave the checks of values to the phone.
- Scripts use it. Don't rename commands, options, variables or the files of a release. Errors go to stderr, with exit code 1.

## Work Guidance
- Commands wait until the phone is done, and say what came of it.
- The commands are listed in three places: `usage` in `main.go`, `run` in `main.go`, and `../docs/ADMIN.md`.

## Verification
- `go vet ./... && go test ./... && gofmt -l .` in this folder.
- New commands are also tried against the app on an emulator.

## Feature Map
- **Commands** — what each command does and prints. Start: `main.go`. Files: `main_test.go`.
- **Statistics** — visits, errors, and what the app needs. Start: `stats.go`. Files: `main.go`, `main_test.go`.
- **Logs** — what happened, also live. Start: `logs.go`. Files: `main.go`, `main_test.go`.
- **Connection** — the login file, requests, and the answers of the API. Start: `client.go`. Files: `main_test.go`.

## Child DOX Index
- (none)
