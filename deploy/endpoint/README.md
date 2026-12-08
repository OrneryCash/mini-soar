# Endpoint side of the ssh responder

Three files on every host you want mini-SOAR to be able to block on — no SIEM,
no agent, no Ansible involved.

```
/usr/local/sbin/minisoar-act        root:root 0755   the wrapper (this folder)
/etc/minisoar/allowlist             root:root 0644   never-block list
~minisoar/.ssh/authorized_keys      the SOAR's key, forced-command only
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
10.10.221.18/32     # Wazuh manager
10.10.221.26/32     # mini-SOAR controller
10.10.221.1/32      # gateway
EOF
```

The wrapper refuses to run if the file is malformed, and refuses any address
inside it. Keep the manager and the controller in this list or you will lose
the path you manage the host through.

## 3. The SSH user and key

```bash
sudo useradd --system --create-home --shell /usr/bin/bash minisoar
sudo install -d -o minisoar -g minisoar -m 0700 /home/minisoar/.ssh
sudo install -o minisoar -g minisoar -m 0600 /dev/null /home/minisoar/.ssh/authorized_keys
```

Append **one line** — the SOAR's public key, with a forced command:

```
command="sudo /usr/local/sbin/minisoar-act $SSH_ORIGINAL_COMMAND",no-pty,no-port-forwarding,no-agent-forwarding,no-user-rc ssh-ed25519 AAAA...your-soar-key... soar-actions
```

That line is what makes the key harmless: it cannot open a shell, cannot
forward ports, and every command it sends is prefixed with the wrapper.

## 4. sudoers — only that one script

```bash
echo 'minisoar ALL=(root) NOPASSWD: /usr/local/sbin/minisoar-act' | sudo tee /etc/sudoers.d/minisoar-act
sudo chmod 0440 /etc/sudoers.d/minisoar-act
sudo visudo -c
```

## 5. Prove it

```bash
# from the SOAR host
ssh -i /home/mini-soar/.ssh/minisoar-act-key minisoar@endpoint 'block 203.0.113.10 60'
ssh -i /home/mini-soar/.ssh/minisoar-act-key minisoar@endpoint 'list'

# on the endpoint
sudo nft list set inet minisoar blocked4
# element stays for 60s, then disappears by itself (flags timeout)
```

## What it can and cannot do

| | |
|---|---|
| Can | block one IPv4 for 60 s … 24 h, unblock it, list the set |
| Cannot | block an allowlisted address, exceed 24 h, isolate the whole host, read files, run a shell |
| Expiry | nftables set timeout — the kernel removes the element; no timer to fail |

`isolate_host` is deliberately **not** part of this wrapper: cutting a whole
host needs the manager/controller allowlist that `isolate-host.sh` (the Wazuh
Active Response script) already implements, and getting it wrong locks you out.
Use Wazuh AR for isolation, or run `isolate-host.sh` by hand.
