# Ansible deployment for mini-SOAR

Replaces the hand-built VM plus `/usr/local/bin/minisoar-update` with one
reviewable play. It owns the host toolchain, the checkout, the build, the
systemd unit and the post-deploy assertions. It does **not** own the config
file, and it does not touch Wazuh.

## Layout

```
deploy/ansible/
  ansible.cfg            inventory default, pipelining
  site.yml               one play, serial 1
  audit.yml              read-only audit of every host; writes reports/
  smoke-test.yml         exercises connection, facts, idempotency, handlers
  RESEARCH.md            research note: findings, scope boundary, phased plan
  inventory/lab.yml      minisoar + lab_services + endhosts groups
  templates/audit-host.md.j2
  roles/minisoar/
    defaults/main.yml    every knob, no secrets
    tasks/base.yml       packages, service account, runtime dirs, Go check
    tasks/app.yml        dirty guard, checkout, gated build, unit, config contract
    tasks/verify.yml     assertions on observed state
    handlers/main.yml    one restart, at the end
    templates/minisoar.service.j2
```

## Lab reality check (audited 2026-12-08)

`audit.yml` was run against all four hosts; `RESEARCH.md` has the full analysis and
`reports/audit-20261208-0913.md` the raw snapshot. Four deltas between this README and
the live VM, in the order they will stop a run:

1. **Go is not at `/usr/local/go`.** It is at `/home/mini-soar/go-tc/go` (go1.27.1) — the
   same path `minisoar-update` uses. `tasks/base.yml` asserts the wrong root and fails first.
2. **No passwordless sudo** on any host: `become` dies with a misleading JSON-parse error
   during fact gathering. Use `-K` for the first run, then own a NOPASSWD rule.
3. **Nine tracked playbooks are modified by the app itself** (the UI rewrites the YAML and
   persists `enabled: false`). The dirty guard stops the play by design; `playbooks/` must be
   separated from the checkout before the first real deploy.
4. **`config.local.yaml` has no `auth:` block** and the running build answers
   `GET /api/stats` with **200**. `verify.yml` expects 401 — so the deploy is also the
   security upgrade, and the auth block must be provisioned before promoting the binary.

## Prerequisites

- SSH key auth from the controller to the host, and passwordless sudo for the
  deploy user (the play uses `become`).
- Go on the target at `minisoar_go_root`. On the current VM that is
  `/home/mini-soar/go-tc/go` (go1.27.1) — not `/usr/local/go`; see
  `RESEARCH.md` F1. The role checks the version, it never installs a toolchain.
- `config.local.yaml` already provisioned in `minisoar_dir` (`/opt/minisoar`),
  mode `0600`, owned by `mini-soar`, containing `auth.users`, `webhook_secret`
  and `server.host`. It is read from the unit's `WorkingDirectory`; the binary
  has no `-config` flag. The play asserts this and fails with instructions; it
  never writes a secret.

## Controller inside the lab (soar)

The Mac is the development machine; the controller that runs these plays is
`soar` (10.10.221.26), the same VM that runs the app. Everything below is the
one-time setup, already done on the current VM.

1. **Install ansible-core (2.20.1 from Ubuntu 26.04).**
   ```bash
   sudo apt-get install -y --no-install-recommends ansible-core
   ```
   `soar` sits behind the campus captive portal: outbound HTTPS returns the
   login page, so `apt-get` fails with `File has unexpected size ... Mirror sync
   in progress?`. When that happens, collect the three packages on a connected
   machine and install them offline:
   ```bash
   # on the host (index is local, no download):
   apt-get install -y --no-install-recommends --print-uris ansible-core
   #   python3-resolvelib, python3-dnspython, ansible-core
   # on the connected machine: fetch those URLs, then
   scp *.deb soar:/tmp/ && ssh soar 'sudo dpkg -i /tmp/*.deb'
   ```
2. **Give the controller its own key.**
   ```bash
   ssh-keygen -q -t ed25519 -N "" -f ~/.ssh/id_ed25519_deploy -C soar-ansible-controller
   ln -sfn ~/.ssh/id_ed25519_deploy ~/.ssh/id_ed25519_lab   # the inventory's path
   ```
   Append `~/.ssh/id_ed25519_deploy.pub` to `authorized_keys` of the login user
   on every managed host (wazuh, shuffle, end-host2 — and soar itself, because
   the play reaches it over loopback SSH).
3. **Copy this directory** to `~/deploy/ansible` on the controller.
4. **Verify.**
   ```bash
   cd ~/deploy/ansible
   ansible-inventory --graph        # 4 hosts, 4 groups
   ansible all -m ping              # 4x SUCCESS
   ansible-playbook audit.yml       # read-only, writes reports/
   ```

Measured on 2026-12-08 from `soar`: `ansible-core 2.20.1`, `ping` SUCCESS on
`soar`, `wazuh`, `shuffle`, `end-host1`, `end-host2`; `audit.yml` completed
with `failed=0` on all five.

Two caveats:

- **`end-host1` (10.10.221.22, Wazuh agent 001) joined later.** Its login had
  no key, so the controller's public key was installed once over password auth;
  from then on it is key-only. No password is stored in this repository or in
  the play.
- **The controller key is a credential.** Anyone who can read
  `~/.ssh/id_ed25519_deploy` on `soar` can log in to the other four hosts as
  their login users. Keep `soar` access limited, and rotate that key when the
  course ends.

## Run

```bash
cd deploy/ansible
ansible-playbook audit.yml                      # read-only, no sudo, writes reports/
ansible-playbook smoke-test.yml --check         # proves Ansible itself, changes nothing
ansible-playbook site.yml --list-hosts          # who it would touch
ansible-playbook site.yml --check --diff -K     # preview, changes nothing
ansible-playbook site.yml -K                    # apply
```

Override the ref for a clinic:

```bash
ansible-playbook site.yml -e minisoar_ref=<commit-sha>
```

Tags: `base`, `app`, `verify`. Use `--tags verify` only after a full run —
`verify` reads facts that `app` registers.

## What it changes on the host

| Step | Change |
|---|---|
| packages | `git gcc libc6-dev sqlite3 curl ca-certificates` present |
| checkout | `git fetch` + checkout `minisoar_ref`, `force=false` |
| build | `go build ./cmd/minisoar` only when HEAD differs from `.built-rev` |
| binary | previous binary kept as `minisoar-go.prev` |
| unit | `/etc/systemd/system/minisoar.service` from the template |
| service | one restart, only when the binary or unit changed |

## What it refuses to do

- **Deploy over a dirty checkout.** `tasks/app.yml` fails when tracked files
  have local edits, naming them. That is the nine damaged playbooks on the lab
  VM: the old edit form rewrote them, so a blind deploy would commit that
  damage into the next build. Restore them first, or pass
  `-e minisoar_allow_dirty=true` for one run after backing them up.
- **Write secrets.** No vault, no `copy: content=` with a token. Config is the
  operator's job; the play only proves it is there and locked down.
- **Touch Wazuh.** No task reaches `.18`; detection content stays out of the
  SIEM, per the project rule.
- **Rebuild on every run.** The `.built-rev` stamp makes a no-op run report
  `changed=0`; without it a `go build` task would restart the service and log
  the admin out on every deploy.

## Rollback

```bash
sudo install -m 0755 /opt/minisoar/minisoar-go.prev /opt/minisoar/minisoar-go
sudo systemctl restart minisoar
```

## Why the unit template matters

The unit only existed on the VM before this, so a rebuilt host could not be
reproduced from the repo. It pins `ProtectSystem=strict`, `NoNewPrivileges`,
`PrivateTmp` and an explicit `ReadWritePaths` list, so the binary can only
write `data/`, `evidence/` and `playbooks/`.
