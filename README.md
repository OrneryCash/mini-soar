# Better Call SOAR — mini-SOAR (Go)

A small, self-hosted SOAR for Thai clinics: it takes alerts from any SIEM
(Wazuh / Elastic / Splunk / Sentinel), matches them against playbooks, gates the
risky actions behind human approval, and reports to LINE — with a Thai web UI.

Originally a 1:1 port of the Python mini-SOAR PoC; the Go build is now the one
that ships.

## Layout

```
cmd/minisoar/          entry point only (flags + app.Main)
internal/app/          the whole service: engine, handlers, storage, UI
  run.go               startup, routing table, template loading
  config.go            config schema + loader (config.yaml → config.local.yaml)
  models.go            alert / incident / action types
  matching.go          pattern + keyword matching, severity floor
  fields.go            field aliases (Wazuh / Elastic / Splunk / Sentinel)
  engine.go            alert → playbook → actions pipeline
  actions.go           notify / block_ip / isolate_host / preserve_evidence / audit
  approvals.go         human gates, time-box
  playbooks.go         YAML load/save, validation, history
  storage.go           SQLite (WAL), audit log, incidents
  auth.go              sessions, PBKDF2 users, webhook secret + CIDRs, CSRF
  line.go              LINE Messaging API payloads + disclosure policy
  line_agg.go          per-incident message aggregation, daily cap
  wazuh.go             Wazuh manager API client (real Active Response)
  responder.go         simulated | wazuh | ansible executors
  handlers_*.go        webhook, admin API, Thai UI pages, settings
  views.go             template data structs
  webutil.go           JSON helpers
  *_test.go            unit + HTTP tests (run from the repo root, see testmain_test.go)
templates/             html/template pages (loaded from the binary's directory)
static/                CSS and client JS
playbooks/             playbook YAML — runtime data the UI edits in place
config.yaml            tracked defaults (never secrets)
config.local.yaml      gitignored: auth.users, webhook_secret, LINE token
deploy/                Ansible role + read-only audit + research note
```

The binary resolves its assets from the executable's directory (falling back to
the working directory when `config.yaml` is not beside it), so `make build` at
the repo root and the deployed `/opt/minisoar` layout behave the same way.

The module path is `minisoar` on purpose: it is host-free. Nothing outside this
repository imports the module, so it does not need to name a forge (and building
never contacts GitHub). Third-party code is still fetched as Go modules —
`mattn/go-sqlite3` and `yaml.v3` — unless you vendor it (`go mod vendor`).

## Build, run, test

Shipping to a clinic or another host: see [`docs/DEPLOY.md`](docs/DEPLOY.md).

```bash
make build            # -> ./minisoar-go  (CGO on, sqlite3)
make test             # go test ./...
make vet fmt-check    # what CI should run
make run              # go run ./cmd/minisoar
```

Without make:

```bash
go build -o minisoar-go ./cmd/minisoar
go test ./...
./minisoar-go                      # http://localhost:8080
```

The service refuses to start without an `auth.users` entry unless
`auth.insecure_dev: true` is set (loopback only). Provision credentials once:

```bash
printf '%s' 'the-password' | ./minisoar-go -hash-password -user admin
./minisoar-go -gen-webhook-secret
```

Both write to `config.local.yaml` beside the binary.

## Parity with the Python version

Identical behaviour, verified live:

- `POST /webhook` — SIEM-agnostic intake (Wazuh / Elastic / Splunk / Sentinel schemas)
- Playbook matching: `pattern` regex + `keywords`, `min_severity` floor, `not_ip` whitelist,
  `rule_id` / `rule_group` in the haystack
- Actions: `notify` (LINE Messaging API / simulated), `block_ip` (stateful, backend-configurable),
  `isolate_host`, `preserve_evidence`, `audit`
- Responders: `wazuh` (Active Response via the manager API), `ssh` (SIEM-independent —
  forced-command wrapper on the endpoint), `ansible` (SIEM-independent — playbook
  calling the same wrapper)
- Human gates with per-step `gate` override, the **locked** `isolate_host` safety envelope,
  and the approval **time-box** (`auto_execute` / `escalate`)
- Thai web UI: dashboard / playbooks / approvals / audit, live-refresh JS, edit modal,
  keyword chips, ordered step list, dry-run preview, undo (revert), delete (custom only)
- SQLite schema identical (WAL + busy_timeout); `playbook_history` undo log
- Concurrency: net/http spawns a goroutine per request, so webhook handling is concurrent
  by default (no event-loop serialization)

## Deliberate deviations

1. **Templates**: Jinja2 syntax (`{% %}` / `{{ }}` filters) rewritten as Go `html/template`
   (`{{range}}` / `{{if}}`). HTML, CSS and all client JS are otherwise reproduced verbatim.
2. **YAML key order**: the Go writer emits keys in struct order
   (`name, description, enabled, gate, locks, when, source, steps`) instead of Python's dict
   order. Valid YAML either way; both apps read each other's files.
3. **`iptables` backend**: stubbed (returns `error` status) — the Go port does not exec
   `iptables`. `firewall_backend: simulated` (the default) behaves identically.
4. **`funcs`/UTF-8**: `str()` mirrors Python's rendering for the field types we handle.

## Not ported (no behavioural equivalent needed)

- `app/core.py::_migrate_legacy_state` — a one-time 2026-08-08 migration of pre-refactor
  SQLite overrides. New DBs never contain those tables.
- `demo/` scripts and `README` of the Python repo.
