# Deploying mini-SOAR (Better Call SOAR) at a site

Operator-facing install guide. For the development repo layout see `../README.md`;
for the lab automation see `../deploy/ansible/README.md`.

> **สรุปภาษาไทย:** ติดตั้งบน Ubuntu/Debian x86_64 เครื่องเดียว ไม่ต้องใช้ Docker หรือ
> ฐานข้อมูลแยก — แตกไฟล์ลง `/opt/minisoar` สร้าง `config.local.yaml` (0600) ตั้ง
> `systemd` เปิดพอร์ตให้เฉพาะ SIEM เข้า `/webhook` แล้วตรวจว่า `/api/stats` ตอบ 401.
> ห้ามเปิด `/webhook` สู่อินเทอร์เน็ต และห้ามรันโดยไม่มี `auth.users`.

---

## 1. What ships

```
mini-soar-<rev>-linux-amd64/
├── minisoar-go                  the binary (cgo + glibc; not static)
├── config.yaml                  defaults, tracked, contains no secrets
├── config.local.yaml.example    template for the site's secrets
├── templates/                   HTML pages — must sit beside the binary
├── static/                      CSS + client JS — must sit beside the binary
├── playbooks/                   seed playbooks (the UI edits these in place)
├── ansi/                        inventory + playbooks for the ansible responder
├── endpoint/minisoar-act        the endpoint wrapper (ssh/ansible responder)
├── minisoar.service             systemd unit (hardened)
└── DEPLOY.md                    this file
```

The binary resolves `templates/`, `static/`, `config.yaml` and `config.local.yaml`
from **its own directory**, so unpack the whole bundle together; do not move just
the binary.

## 2. Requirements

| Item | Minimum | Notes |
|---|---|---|
| OS | Ubuntu 22.04 / Debian 12, x86_64 | glibc 2.35+; the binary is not static |
| CPU / RAM | 1 vCPU / 1 GB | 2 GB comfortable; a build on the host needs more than a run |
| Disk | 10 GB | SQLite + evidence snapshots grow with alert volume |
| Inbound | 8080/tcp **from the SIEM only** | `/webhook` is machine-only; the UI is separate |
| Inbound | 443/tcp from the admin LAN | only if you front it with TLS (recommended) |
| Outbound | 443 to `api.line.me` | LINE Messaging API |
| Runtime | none extra | no Docker, no Postgres, no Java |

## 3. Create the service account and directories

```bash
sudo useradd --system --create-home --shell /usr/sbin/nologin mini-soar
sudo install -d -o mini-soar -g mini-soar -m 0750 /opt/minisoar
sudo install -d -o mini-soar -g mini-soar -m 0750 /opt/minisoar/{data,evidence,playbooks}
```

## 4. Unpack

```bash
sudo tar -xzf mini-soar-<rev>-linux-amd64.tar.gz -C /opt/minisoar --strip-components=1
sudo chown -R mini-soar:mini-soar /opt/minisoar
sudo chmod 0755 /opt/minisoar/minisoar-go
```

## 5. Provision the secrets (once, by hand)

The play and the binary never invent credentials; two commands write
`config.local.yaml` beside the binary:

```bash
cd /opt/minisoar
sudo -u mini-soar ./minisoar-go -hash-password -user admin      # paste a password
sudo -u mini-soar ./minisoar-go -gen-webhook-secret             # writes the secret + prints the SIEM snippet
```

Then edit `/opt/minisoar/config.local.yaml` and set at minimum:

```yaml
server:
  host: 10.10.221.26        # the site's LAN address; loopback-only is the default
  port: 8080
auth:
  users:
    admin: "pbkdf2$sha256$..."   # from -hash-password
webhook_secret: "..."            # from -gen-webhook-secret
line:
  channel_access_token: "..."
  target_id: "U..."
```

```bash
sudo chown mini-soar:mini-soar /opt/minisoar/config.local.yaml
sudo chmod 0600 /opt/minisoar/config.local.yaml
```

The process **refuses to start** while `auth.users` is empty. `auth.insecure_dev:
true` is a loopback-only demo escape hatch; it will not bind any other address.

## 6. Install the unit

```bash
sudo install -m 0644 /opt/minisoar/minisoar.service /etc/systemd/system/minisoar.service
sudo systemctl daemon-reload
sudo systemctl enable --now minisoar
systemctl status minisoar --no-pager
```

The unit runs `ExecStart=/opt/minisoar/minisoar-go` with
`WorkingDirectory=/opt/minisoar`, `ProtectSystem=strict`, `NoNewPrivileges`,
`PrivateTmp` and `ReadWritePaths` limited to `data/`, `evidence/`, `playbooks/`.
It has **no `-config` flag** — configuration is read from the working directory.

## 7. Firewall

```bash
# webhook: SIEM only
sudo ufw allow from 10.10.221.18 to any port 8080 proto tcp
# UI: admin LAN via TLS proxy (if used)
sudo ufw allow from 10.10.221.0/24 to any port 443 proto tcp
sudo ufw enable
```

Never expose 8080 to the internet. If the UI must be reachable outside the LAN,
put nginx/Caddy in front with TLS and keep the backend on loopback
(`server.host: 127.0.0.1`).

## 8. Wire the SIEM (Wazuh)

`-gen-webhook-secret` prints the exact block. On the manager, `ossec.conf`:

```xml
<integration>
  <name>custom-minisoar</name>
  <hook_url>http://10.10.221.26:8080/webhook</hook_url>
  <alert_format>json</alert_format>
  <options>X-Mini-SOAR-Secret=THE_SECRET</options>
</integration>
```

`/var/ossec/integrations/custom-minisoar` must exist and POST the alert JSON to
`hook_url` with `X-Mini-SOAR-Secret`. Any SIEM works: `POST /webhook` with that
header and a JSON body; `fields.go` lists the accepted field aliases.

Second layer, optional but recommended — pin the source:

```yaml
webhook_allow_cidrs:
  - 10.10.221.18/32
```

Manual proof the pipe is alive:

```bash
curl -sS -X POST http://10.10.221.26:8080/webhook \
  -H 'Content-Type: application/json' \
  -H "X-Mini-SOAR-Secret: $SECRET" \
  -d '{"title":"install check","severity":8,"host":"end-host1","src_ip":"203.0.113.10"}'
```

## 9. Wire LINE

1. LINE Developers console → your Messaging API channel → **Channel access token**.
2. Target ID: `U…` (one person), `C…` (group), `R…` (room). A group costs one
   message **per recipient** against the quota.
3. Put both in `config.local.yaml`, restart, then use **`/line` → Send test**.

`notify` is the only action that leaves the box by default; see `/settings` for
the per-action mode (`simulated` / `real`).

## 9b. Running without a SIEM (the ssh responder)

Intake is already SIEM-agnostic: `POST /webhook` with `X-Mini-SOAR-Secret` accepts
any JSON, and `fields.go` maps Wazuh/Elastic/Splunk/Sentinel field names. Nothing
about receiving an alert requires Wazuh.

Real *actions* were the SIEM-bound part. Two executors remove that dependency:
`ssh` (nothing extra on the SOAR) and `ansible` (reuses ansible-core + an
inventory + playbooks). Both call the same root-owned wrapper on the endpoint,
so the guardrails are identical.

```yaml
# config.local.yaml
responder: ssh
ssh:
  user: minisoar                     # login on the endpoint
  key: /opt/minisoar/ssh/minisoar-act-key
  timeout_seconds: 15
  hosts:                             # alert host name -> address
    end-host1: 10.10.221.22
```

Endpoint setup (wrapper, allowlist, forced-command key, sudoers) is
`deploy/endpoint/README.md`. Or use Ansible as the transport, if the site already
runs it:

```yaml
responder: ansible
ansible:
  binary: ansible-playbook            # default: found on PATH
  inventory: ansi/inventory/hosts.yml
  playbook_dir: ansi/playbooks
  timeout_seconds: 60
```

`ansi/playbooks/block.yml` runs `sudo -n /usr/local/sbin/minisoar-act block …`,
then reads the set back and asserts the address is in it — a zero exit means the
block happened, not "queued". The inventory maps an alert's `host` to an address
and a login (`ansi/inventory/hosts.yml` is the lab example).

What both can do:

| Action | ssh / ansible | Notes |
|---|---|---|
| `block_ip` | **yes** | IPv4, 60 s – 24 h, enforced with an nftables set that expires by itself |
| `isolate_host` | no | needs the endpoint allowlist of manager/controller — use the Wazuh AR script |

The guardrails live on the endpoint: the allowlist cannot be blocked, the TTL is
capped, and the key is a forced command (`sudo /usr/local/sbin/minisoar-act
$SSH_ORIGINAL_COMMAND`) so it cannot open a shell. A compromised SOAR can pick an
IP and a duration — nothing else.

Proof on the lab endpoint:

```bash
ssh -i act-key minisoar@end-host1 'block 203.0.113.10 60'
ssh -i act-key minisoar@end-host1 'list'      # element with "expires 59s"
# 65 s later: the kernel removed it; no timer, no cleanup job
```

## 10. Verify — do not skip

| Check | Command | Expected |
|---|---|---|
| Service | `systemctl is-active minisoar` | `active` |
| Port | `ss -ltn \| grep 8080` | listening on the site address |
| Login page | `curl -s -o /dev/null -w '%{http_code}' http://HOST:8080/login` | `200` |
| Auth armed | `curl -s -o /dev/null -w '%{http_code}' http://HOST:8080/api/stats` | **`401`** |
| Webhook armed | `curl -s -o /dev/null -w '%{http_code}' -X POST http://HOST:8080/webhook -d '{}'` | **`401`** |
| Webhook accepts | step 8's signed curl | `200` with `{"accepted":…}` |
| Config locked | `stat -c '%a %U' /opt/minisoar/config.local.yaml` | `600 mini-soar` |

A `200` on `/api/stats` without a session means auth is **not** armed — stop and
fix it before exposing the host.

## 11. Day-2 operations

**Logs**
```bash
journalctl -u minisoar -f          # the unit logs to the journal
```

**Upgrade** (keep the previous binary, back up first)
```bash
sudo systemctl stop minisoar
sudo -u mini-soar sqlite3 /opt/minisoar/data/minisoar.db ".backup '/var/backups/minisoar-$(date +%F).db'"
sudo cp /opt/minisoar/minisoar-go /opt/minisoar/minisoar-go.prev
sudo tar -xzf mini-soar-<newrev>-linux-amd64.tar.gz -C /opt/minisoar --strip-components=1
sudo chown -R mini-soar:mini-soar /opt/minisoar
sudo systemctl start minisoar && systemctl is-active minisoar
```

There is **no schema-migration framework**. Back up the DB before every upgrade;
if the new build changes the schema, that backup is the rollback.

**Rollback**
```bash
sudo install -m 0755 /opt/minisoar/minisoar-go.prev /opt/minisoar/minisoar-go
sudo systemctl restart minisoar
```

**Backup / restore** — three things, not one:
```bash
# 1. the database (WAL mode: use .backup, not cp)
sqlite3 /opt/minisoar/data/minisoar.db ".backup '/backup/minisoar.db'"
# 2. operator-edited playbooks
tar -czf /backup/playbooks.tgz -C /opt/minisoar playbooks
# 3. evidence snapshots (customer data — treat as sensitive)
tar -czf /backup/evidence.tgz -C /opt/minisoar evidence
```
Restore: stop the service, put the three back, start it, re-run section 10.

**Isolation on endpoints** (optional): `deploy/active-response/isolate-host.sh`
goes to each agent's `/var/ossec/active-response/bin/`, with the site allowlist in
`/var/ossec/etc/minisoar-isolate.conf`. The allowlist and TTL live on the
endpoint, so a compromised SOAR cannot widen them.

## 12. Hardening checklist

- [ ] `config.local.yaml` is `0600 mini-soar`; `config.yaml` holds no secret
- [ ] `webhook_allow_cidrs` pinned to the SIEM's address
- [ ] 8080 reachable only from the SIEM; UI behind TLS if off-LAN
- [ ] `auth.users` set; `/api/stats` returns 401
- [ ] Human gates left at `hold`; `isolate_host` stays locked
- [ ] `firewall_backend: simulated` unless you have tested `iptables` on the site
- [ ] Backup job covers DB + playbooks + evidence
- [ ] Time sync (NTP) enabled — approval timestamps and TTLs depend on it

## 13. Fleet install (more than one site)

`deploy/ansible/` does the same steps idempotently: user, dirs, checkout, build,
unit, restart, then verifies service + port + 401 + build stamp. Point the
inventory at the new host, pin `minisoar_ref` to a commit, and run
`ansible-playbook site.yml -K`. Details, including the controller setup:
`deploy/ansible/README.md`.

## 14. Not product-ready yet — know before you promise

| Gap | Consequence |
|---|---|
| No signed release / installer package | the operator trusts the tarball they were handed; add a SHA-256 and, later, a signature |
| No database migrations | an upgrade that changes the schema needs a manual plan |
| Single tenant, SQLite, one process | fine for one clinic; not for many sites or HA |
| LINE is the only push channel | Telegram/email would each be a small adapter |
| Thai UI only | an English locale is work, not configuration |
| No `/healthz` or metrics endpoint | monitoring is `systemctl` + journal today |
| No license file or support terms | decide before handing it to a customer |

These are the honest limits of calling it a product today. The install above is
reproducible; the release process around it (signing, versioning, support) is not
built yet.
