# Ansible for the Better Call SOAR lab — research and design note

**Date:** 2026-12-08 · **Controller:** `soar` (10.10.221.26) — ansible-core 2.20.1 on Python 3.14.
The Mac is only the development machine (ansible-core 2.21.7 / Python 3.13.12); the plays run
from inside the lab. Setup for that controller is in `README.md`.
**Evidence:** every number below is from `reports/audit-20261208-0913.md`, produced by
`ansible-playbook audit.yml` against the four live hosts. Nothing was changed on any host.

> **Update (later the same day).** The Wazuh Active Response path was removed. The
> `ansible` responder now executes both `block_ip` and `isolate_host` through the
> endpoint wrapper (`deploy/endpoint/minisoar-act`), so Wazuh is an alert source
> only. Sections below that describe AR as the only real executor are kept as the
> research record of the starting point, not as current design.

> **สรุปสั้น (ไทย).** Ansible เหมาะกับงานนี้เพราะทุกเครื่องเป็น Ubuntu + SSH อยู่แล้ว และไม่ต้องติดตั้ง
> agent เพิ่ม สิ่งที่ได้คือ deployment ที่ทำซ้ำได้ (idempotent), audit แบบอ่านอย่างเดียว และหลักฐานว่า
> เครื่องจริงตรงกับ repo หรือไม่ — ซึ่งผล audit วันนี้พบว่า**ไม่ตรง 6 จุด** รวมถึง Go toolchain อยู่คนละที่
> กับที่ playbook คาดไว้, checkout ล้าสมัย 2 commit, playbook 9 ไฟล์ถูกแก้จาก UI, config ไม่มี `auth:`
> และ API ตอบ 200 โดยไม่ต้องล็อกอิน. รายละเอียดด้านล่างเป็นภาษาอังกฤษเพื่อใช้ใน repo/report.

---

## 1. What Ansible is, in this project's terms

Ansible is an agentless configuration manager: the controller opens an SSH session, copies a small
Python module to the target, runs it, and deletes it. Nothing is installed on the managed host, no
port is opened, and no daemon is left behind. For a lab whose hosts are already reachable over SSH
with a key, that is the whole prerequisite.

| Concept | What it means here |
|---|---|
| **Inventory** | `inventory/lab.yml` — one group per role (`minisoar`, `lab_services`, `endhosts`), not per host, so a clinic and the lab run the same play. |
| **Module** | The unit of work: `apt`, `user`, `file`, `git`, `template`, `systemd`, `uri`. Each one describes a *state*, not a command. |
| **Idempotency** | Running the play twice must report `changed=0` the second time. This is the property that makes a deploy safe to re-run and is the main thing to test. |
| **Facts** | What the host reports about itself (`ansible_distribution`, `ansible_memtotal_mb`, `ansible_facts.services`). Assertions are built on facts, not on what the play believes it did. |
| **Handler** | A task that runs once, at the end, only if notified. Used so a deploy restarts the service once instead of after every file write. |
| **Check mode** | `--check --diff` previews the changes without applying them. Read-only probes must be marked `check_mode: false` so the preview tells the truth. |
| **Tags** | `base`, `app`, `verify` let a re-run touch one phase. |
| **become** | sudo on the target. Needs either a password (`-K`), a vaulted `ansible_become_password`, or a NOPASSWD rule. |
| **No control node on the target** | Unlike Puppet/Chef, there is nothing to bootstrap, patch, or keep alive on the VM. That matters on a 1.6 GB host. |

Version fit (measured, not assumed): controller Python 3.13.12; every target runs Ubuntu 26.04 with
Python 3.14.4; ansible-core 2.21 supports control-node 3.12–3.14 and target 3.9–3.14. The `ping`
module already discovered `/usr/bin/python3.14` on all four hosts — inside the matrix at both ends.

## 2. The lab as measured today

| Host | IP | Login | vCPU / RAM / disk | Group | What Ansible should own |
|---|---|---|---|---|---|
| `soar` | 10.10.221.26 | `mini-soar` | 2 / **1642 MB** / 22 GB free | `minisoar` | Go build, checkout, unit, service, post-deploy assertions |
| `wazuh` | 10.10.221.18 | `wazuh` | 4 / 15476 MB / **10 GB free** | `lab_services` | custom rules/decoders, `ossec.conf` fragments, manager restart, agent enrollment |
| `shuffle` | 10.10.221.20 | `shuffle` | 4 / 7424 MB / 15 GB free | `lab_services` | the compose file (pinned) and `docker compose up -d` — **not** individual containers |
| `end-host2` | 10.10.221.29 | `end-host2` | 2 / 3398 MB / 21 GB free | `endhosts` | Wazuh agent package, `ossec.conf` (manager address, groups), service state |

All four answer `ping` over the lab key. All four run `wazuh`/`minisoar`/`docker` as systemd units and
Python 3.14. None has passwordless sudo.

## 3. Findings — where the deployment note and the hosts disagree

### F1. The Go toolchain exists, but not where the role looks

The role pins `minisoar_go_root: /usr/local/go` and asserts on it. On the host the toolchain is at
`/home/mini-soar/go-tc/go/bin/go` — **go1.27.1**, exactly the pinned version, 282 MB, with a 146 MB
build cache. `/usr/local/go` does not exist, so `tasks/base.yml` fails its assert before doing
anything, even though the host can build perfectly well.

The same path appears in the hand-written `/usr/local/bin/minisoar-update` (`GO=/home/mini-soar/go-tc/go/bin`),
which is the strongest evidence that the per-user location is deliberate, not an accident.

**Fix:** make `minisoar_go_root` default to the observed path, or add an auto-detect that checks
`/usr/local/go`, `/usr/lib/go-*`, and `~$(deploy user)/go-tc/go` in that order and fails with the
list it tried. Pinning the version stays; only the root becomes discovered.

### F2. The checkout is two commits behind, and the host's `origin/main` ref is stale

| | Value |
|---|---|
| Host HEAD | `15c371d` (2026-10-15 18:35:32 +07) |
| Host `origin/main` | `15c371d`, last `git fetch` 2026-10-16 05:01 UTC |
| Controller `origin/main` | `81dc2b1` — *security: close seven confirmed defects*, plus `1d21dcf` (Better Call SOAR rename) |

A naive "am I behind?" check built on `git rev-list HEAD..origin/main` reports **0**, because the
host's remote-tracking ref was frozen on 16 October. Any drift detection must fetch first, or compare
against a SHA the controller supplies. This is the concrete reason the role uses the `git` module
(which fetches) and accepts `-e minisoar_ref=<sha>` rather than shelling out to `git status`.

### F3. Nine tracked playbook files are modified — by the application itself

`git status` on the host shows nine modified files under `playbooks/`. The diff is not damage:

```diff
-enabled: true
+enabled: false          # an operator turned the playbook off in the Thai UI
-  pattern: phish|...
+    pattern: phish|...  # yaml.v3 re-indents the list on save
```

The app persists UI edits by re-serialising the YAML (README documents this as deliberate deviation
#2 — key order follows the Go struct). So **the repository tracks files that the running program
rewrites**, and any deploy that insists on a clean checkout will refuse forever. `force: true` would
silently throw away the operator's `enabled: false` — worse.

**Fix (design, not a flag):** stop treating runtime data as source. Keep `playbooks/*.yaml` in the
repo as *seed defaults* and point the service at a state directory outside the checkout
(`/var/lib/minisoar/playbooks`, or keep `/opt/minisoar/playbooks` and `git update-index --skip-worktree`
is **not** recommended — it hides the problem). Alternatively accept `playbooks/` as data, ship it with
`copy: force=false` on first install, and remove it from the git working tree's tracked set.

This is the single most important finding for anyone who runs the play tomorrow: on the current host,
`site.yml` stops at the dirty guard by design.

### F4. The running build has no authentication, and the role would fail it — correctly

| Observation | Value |
|---|---|
| `config.local.yaml` | mode `600`, owner `mini-soar:mini-soar`, 1231 bytes |
| Keys present | `line`, `wazuh` — **no `auth:` block** |
| `GET /api/stats` without credentials | **200** |
| Binary mtime | 2026-10-15 11:35:38 UTC = 18:35:38 +07 — six seconds after commit `15c371d` (18:35:32 +07) |

So the binary *is* the 15 October build, and the 15 October build served the API unauthenticated. The
auth hardening lives in the 2 December commits (`81dc2b1`) and later local work. `tasks/verify.yml`
asserts **401** on `/api/stats`; on today's host that assertion fails, which is the role doing its job:
a deploy from `main` is also *a security upgrade*, and it must not be promoted unless the 401 appears.

Ordering consequence: the first real deploy changes behaviour for the admin (login required), so it
should go out with the config `auth:` block provisioned first, then the binary.

### F5. No host has passwordless sudo

`sudo -n true` fails on all four. `become: true` will therefore die during fact gathering with
`Module result deserialization failed: No start of json char found` — an error that looks like a
broken module or interpreter and is neither. Three legitimate options:

1. **NOPASSWD for the deploy user, narrowly scoped** (recommended): one sudoers file per host,
   `mini-soar ALL=(root) NOPASSWD: /usr/bin/apt-get, /usr/bin/systemctl, /usr/bin/install …` — or
   simply `ALL` for a lab account, stated as an accepted risk.
2. **Vaulted become password:** `ansible_become_password: "{{ vault_become_password }}"` per host,
   decrypted with `--ask-vault-pass`. Better for clinics, one more secret to hold.
3. **`-K` at run time:** fine interactively, useless in a scheduled run.

Chicken-and-egg: writing the sudoers file is itself a root action. For the first run use `-K` (or a
one-time manual `visudo`), then let Ansible own the rule afterwards under its own tag.

### F6. The unit is already hardened — the template catches up, it does not rescue

`systemctl cat minisoar` shows `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
`ProtectHome`, and `ReadWritePaths` for `data/ evidence/ playbooks/` — 3/3 of the markers the role
grep-checks. The role's template writes the same policy from the repo, so a rebuilt host is
reproducible; the drift risk was that the unit only existed on the VM. No behavioural change expected,
and the handler should report `changed` only because the file text differs (`yes` vs `true`).

### F7. Shuffle is a 25-container vendor stack — Ansible's job is the compose file, not the containers

`docker ps`: **25 running, 0 unhealthy**, backend image `ghcr.io/shuffle/shuffle-backend:latest`,
compose file `/home/shuffle/Shuffle/docker-compose.yml`. Managing individual containers with Ansible
would fight Shuffle's own orchestrator. The correct scope is: pin the compose file's image tags
(`latest` is not reproducible), template it, `docker compose up -d`, and verify `/api/v1/getinfo`
answers. Never `docker system prune` here.

### F8. Wazuh: two enrolled agents, one custom rule file, and a full `ossec.conf` we should not own

`wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard` all active; `client.keys` has **2** entries;
`local_rules.xml` is 497 bytes last touched 2026-09-18; `ossec.conf` is `660 root:wazuh`. The
installer (and the dashboard) own that file's structure. Ansible should deploy *files* into
`etc/rules/` and `etc/decoders/`, use `blockinfile`/`lineinfile` for the few settings it must change,
then `wazuh-control restart` — never template the whole file from the repo, which would drop
certificates, cluster config and indexer credentials the installer wrote.

## 4. Design that survives those findings

| Decision | Why (tied to the finding) |
|---|---|
| Build on the target, not cross-compile | `go.mod` requires `mattn/go-sqlite3` → cgo; macOS arm64 → linux/amd64 needs a full cross C toolchain. Target build is one mechanism for lab and clinic (F1). |
| `git` module with `force=false`, pinned `minisoar_ref` | Fetch is what makes "behind" real (F2); `force` would discard operator state (F3). |
| Content-based rebuild key: `.built-rev` stamp vs `git rev-parse HEAD` | A bare `go build` reports changed every run, restarting the service and logging the admin out. The stamp is missing today, so the first run builds once and then goes quiet. |
| Promote binary in steps, keep `.prev` | Rollback becomes a file swap + restart, not a rebuild on a 1.6 GB VM. |
| Restart once, through a handler; `flush_handlers` before verify | Users are logged out at most once per deploy (F4 ordering). |
| Assertions on observed state: service active, port bound, **401** unauthenticated, stamp == HEAD, config 0600 + `auth:` | The 200 in F4 is exactly what an assertion catches and a `changed=0` run does not. |
| Secrets never in the play; config contract only (`exists`, `0600`, owner, `auth:` key) | No vault bootstrap for a non-expert operator; a public repo stays clean. |
| `serial: 1`, low forks | The app VM has 1642 MB total / 1213 MB available (F1). Parallel apt + build on this class of host risks the OOM killer. |
| `check_mode: false` on every read-only probe | `command`/`shell` are skipped in `--check`, so the dirty guard would otherwise pass on a dirty tree (F3) while reporting success. |
| Tags `base` / `app` / `verify`; `become` variable | A verify-only run must work without root (F5). |

## 5. Scope boundary — what Ansible must *not* touch

| Host | Owned by Ansible | Left alone (vendor / operator) |
|---|---|---|
| `soar` | packages, service account, checkout, build, unit, service, assertions | `config.local.yaml` (operator-provisioned), `data/`, `evidence/` (runtime) |
| `wazuh` | `etc/rules/*.xml`, `etc/decoders/*.xml`, named `ossec.conf` blocks, manager restart | the Wazuh installer's indexer/dashboard config, certificates, cluster keys |
| `shuffle` | compose file (pinned tags), `docker compose up -d`, health check | workflow JSON (owned by the Shuffle UI/API), 25 spawned containers |
| `end-host2` | agent package, `ossec.conf` (manager IP, groups), service | the host's own workload, root-only agent internals |

## 6. Phased plan

| Phase | Work | Effort | Risk |
|---|---|---|---|
| 0 ✅ | `audit.yml` — read-only snapshot, lint-clean at `production` profile | done | none |
| 1 | Fix `minisoar_go_root` (F1), decide the become path (F5), run `--check --diff` | ~1 h | none (no writes) |
| 2 | Separate mutable playbooks from the checkout (F3), provision `auth:` on the host (F4), first real deploy pinned to `81dc2b1`, confirm 401 | ~half a day | service restart; admin logout once |
| 3 | `wazuh_rules` role (tag-gated apply, API verify), `wazuh_agent` role for `end-host2` | ~1 day | manager restart drops agents for seconds |
| 4 | `shuffle` compose pin + recreate, CI gate (`ansible-lint` + `--check`), weekly audit diff | ~half a day | container restart, workflows pause briefly |

Phase 3 is where Ansible pays for itself beyond this one app: the same inventory then manages the
agent fleet and the SIEM's rule content, which today is copied by hand.

## 7. Runbook

```bash
cd deploy/ansible

# read-only: never changes anything, needs no sudo
ansible-playbook audit.yml

# enumerate what a deploy would touch
ansible-playbook site.yml --list-hosts --list-tasks

# preview (needs root for apt/unit tasks)
ansible-playbook site.yml --check --diff -K

# apply, pinned
ansible-playbook site.yml -K -e minisoar_ref=81dc2b1

# second run must be a no-op: changed=0, handler silent
ansible-playbook site.yml -K

# verify-only, no root
ansible-playbook site.yml --tags verify -e minisoar_become=false
```

Lint gate (today: 0 failures at the `production` profile for all 8 files):

```bash
uvx --from ansible-lint ansible-lint deploy/ansible
```

## 8. Honest limits

- **Is it overkill?** For one Go binary on one VM, a Makefile + `rsync` + `systemctl restart` is
  less machinery. Ansible earns its place here because (a) the hand-built VM had drifted in six
  measurable ways that nobody had noticed, (b) the same inventory now reaches the SIEM, the SOAR
  stack and the endpoint, and (c) the course report needs reproducible deployment evidence, which
  a shell script in `/usr/local/bin` cannot provide.
- **Small-VM builds.** 1.6 GB is enough for this build (sqlite3 is the only cgo dependency) but not
  for a parallel build plus apt on the same host. Keep `serial: 1` and do not add `forks: 10`.
- **`latest` tags.** Shuffle's backend runs `ghcr.io/shuffle/shuffle-backend:latest`; two hosts built
  from "latest" on different days are not the same system. Pin digests before calling the stack
  reproducible.
- **Vendor-owned trees.** Every task that writes inside `/var/ossec` or the Shuffle compose directory
  is a task that a vendor upgrade can invalidate. They belong behind their own tag with a printed
  warning, never in the default run.
- **Secrets in `lab.env`** were exposed in chat earlier and are marked burned; rotating them is a
  prerequisite for any clinic deployment, independent of Ansible.

## 9. References

- Ansible docs — *Releases and maintenance* (support matrix):
  <https://docs.ansible.com/projects/ansible/latest/reference_appendices/release_and_maintenance.html>
- `ansible.builtin` module index: <https://docs.ansible.com/ansible/latest/collections/ansible/builtin/>
- `ansible-lint` profiles (`min` … `production`): <https://ansible.readthedocs.io/projects/lint/profiles/>
- systemd hardening directives used by the unit:
  <https://www.freedesktop.org/software/systemd/man/systemd.exec.html>
- Wazuh — rules/decoders layout: <https://documentation.wazuh.com/current/user-manual/ruleset/>
- Shuffle — docker compose deployment:
  <https://shuffler.io/docs/installation#docker>
