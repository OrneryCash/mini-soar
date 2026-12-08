# Endpoint side of the ansible responder

Four things on every host mini-SOAR may block on. No SIEM, no agent.

```
/usr/local/sbin/minisoar-act        root:root 0755   the wrapper (this folder)
/etc/minisoar/allowlist             root:root 0644   never-block list
/etc/sudoers.d/minisoar-act         root:root 0440   only the wrapper, no password
~minisoar/.ssh/authorized_keys      the SOAR's key (a normal login — see §3)
```

## 1. The wrapper

```bash
sudo install -o root -g root -m 0755 minisoar-act /usr/local/sbin/minisoar-act
sudo install -d -o root -g root -m 0755 /etc/minisoar
```

## 2. The allowlist (this file is the security boundary)

```bash
sudo tee /etc/minisoar/allowlist >/dev/null <<'EOF'
# One IPv4 address or CIDR per line. Nothing here can ever be blocked.
127.0.0.0/8
10.10.221.18/32     # Wazuh manager (if any)
10.10.221.26/32     # mini-SOAR
10.10.221.1/32      # gateway
EOF
sudo chmod 0644 /etc/minisoar/allowlist
```

The wrapper refuses to run if the file is malformed, and refuses any address
inside it. Keep the SOAR and the gateway in the list or you will lose the path
you manage the host through.

## 3. The SSH user and key

Ansible needs a **normal login session** — do not use a forced command here; it
replaces the command Ansible asks to run, and Ansible stops working. The
restriction is the sudoers rule in §4 instead.

```bash
sudo useradd --system --create-home --shell /bin/bash minisoar
sudo install -d -o minisoar -g minisoar -m 0700 /home/minisoar/.ssh
sudo install -o minisoar -g minisoar -m 0600 /dev/null /home/minisoar/.ssh/authorized_keys
```

Append the SOAR's public key with the forwarding features disabled (they are
never needed and only widen what a stolen key can do):

```
no-port-forwarding,no-agent-forwarding,no-user-rc ssh-ed25519 AAAA...your-soar-key... minisoar-actions
```

## 4. sudoers — only that one script, no password

```bash
echo 'minisoar ALL=(root) NOPASSWD: /usr/local/sbin/minisoar-act' | sudo tee /etc/sudoers.d/minisoar-act
sudo chmod 0440 /etc/sudoers.d/minisoar-act
sudo visudo -c
```

**Do not use `become: true`** in the playbook: Ansible would wrap the command in
`/bin/sh -c`, which this rule deliberately does not allow. The playbook calls
`sudo -n /usr/local/sbin/minisoar-act …` as the login user instead.

## 5. Inventory entry on the SOAR

```yaml
# ansi/inventory/hosts.yml
end-host1:
  ansible_host: 10.10.221.22
  ansible_user: minisoar
  ansible_ssh_private_key_file: ~/.ssh/minisoar-actions
```

## 6. Prove it

```bash
# from the SOAR
ansible-playbook -i ansi/inventory/hosts.yml ansi/playbooks/block.yml \
  --limit end-host1 -e ip=203.0.113.10 -e duration=60
# ok=3 changed=1 failed=0 — the last task asserts the address is in the set

# on the endpoint
sudo nft list set inet minisoar blocked4
# element stays for 60 s, then disappears by itself (flags timeout)
```

## What it can and cannot do

| | |
|---|---|
| Can | block one IPv4 for 60 s … 24 h, unblock it, list the set |
| Can (isolation) | drop everything except loopback, the allowlist and the live SSH peers; auto-undo via a systemd timer armed *before* the rules are applied |
| Cannot | block an allowlisted address, exceed 24 h, isolate with an empty allowlist, get a root shell beyond this one command |
| Expiry | nftables set timeout — the kernel removes the element; no timer to fail |

Isolation is the one verb that can lock a machine out. It refuses when the
allowlist has no IPv4 entry, always allows the live SSH peers, and arms the
auto-undo timer before applying the chains — if the timer cannot be armed, no
isolation happens. Test it first on a host you can also reach through a console.

## Residual risk, stated plainly

The key in §3 gives a login as `minisoar`. That account can run exactly one
command as root, but it can also read what that user can read. Mitigations: a
dedicated account with nothing else on it, SSH restricted to the SOAR's address,
and the key rotated when the engagement ends.
