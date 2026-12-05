# OPC-9 Interactive Ubuntu Honeypot

A shared, disposable Ubuntu 24.04 container behind browser terminals. OPC-9 Compute Systems is **fictional**.

```
Browser ──► Render (Flask page + iframe) ──► https://term.<your-domain>  (Cloudflare Tunnel)
                                                   │ cloudflared (outbound only, on the VM)
                                           ┌───────▼──────── Ubuntu 24.04 VM (dedicated) ────────┐
                                           │ gateway 127.0.0.1:8080  logging proxy ─► ttyd        │
                                           │ dashboard 127.0.0.1:8081 (Basic auth + CF Access)    │
                                           │ /opt/opc9/data/opc9.db   (logs, outside sandbox)     │
                                           │ ┌─ Docker: opc9-sandbox 172.30.0.10 (no egress) ───┐ │
                                           │ │ ttyd ─► login.sh ─► real bash, shared PID/fs     │ │
                                           │ └──────────────────────────────────────────────────┘ │
                                           └──────────────────────────────────────────────────────┘
```

Each browser tab = one ttyd connection = one real `bash` inside the **same** container, so all visitors share
one process namespace and filesystem. Nothing is simulated.

## 1. Layout
```
opc9-honeypot/
├── render.yaml                  # Render blueprint (repo root)
├── website/                     # deployed to Render
│   ├── app.py  requirements.txt
│   └── templates/{terminal.html,page.html}
└── vm/                          # copied to /opt/opc9/vm on the VM
    ├── docker-compose.yml  daemon.json
    ├── sandbox/{Dockerfile,entrypoint.sh,login.sh}
    ├── gateway/{app.py,db.py,sampler.py,requirements.txt,gateway.env.example}
    ├── cloudflared/config.yml.example
    ├── scripts/{setup-vm.sh,firewall.sh,reset.sh}
    └── systemd/*.service *.timer
```

## 2. Provision the VM
Create an Ubuntu 24.04 VM at any provider (2 vCPU / 4 GB / 30 GB is plenty). **Dedicate it to this project**: no other
services, no secrets, no shared network with anything you care about. Allow inbound SSH only (no web ports needed).

```bash
scp -r opc9-honeypot/vm you@VM:~/vm          # or git clone
ssh you@VM
sudo bash ~/vm/scripts/setup-vm.sh
```
This installs Docker, enables `userns-remap`, creates the `opc9` user, a venv, UFW (deny inbound except SSH), and
systemd units. Keep the VM patched: `unattended-upgrades` is installed; reboot after kernel updates.

## 3. Configure secrets
```bash
sudo nano /etc/opc9/gateway.env
```
| Variable | Meaning |
|---|---|
| `INGEST_KEY` | shared secret; Render sends it so the gateway accepts web-request logs (`openssl rand -hex 32`) |
| `DASH_USER` / `DASH_PASS` | dashboard Basic auth |
| `FRAME_ANCESTORS` | your Render URL(s) allowed to iframe the terminal |
| `MAX_TOTAL`, `MAX_PER_IP`, `IDLE_SECONDS`, `MAX_SESSION_SECONDS` | connection/session limits |

## 4. Start the sandbox, firewall, gateway
```bash
cd /opt/opc9/vm && sudo docker compose up -d --build
sudo systemctl enable --now opc9-firewall opc9-gateway opc9-sampler opc9-reset.timer opc9-rebuild.timer
curl -s http://127.0.0.1:8080/healthz          # ok
```

## 5. Cloudflare Tunnel (HTTPS, no inbound ports)
You need a domain on Cloudflare. Hostnames: `term.example.com` (terminal) and `admin.example.com` (dashboard).
```bash
# install cloudflared (see developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/)
cloudflared tunnel login
cloudflared tunnel create opc9                      # prints <TUNNEL_UUID>
sudo mkdir -p /etc/cloudflared
sudo cp ~/.cloudflared/<TUNNEL_UUID>.json /etc/cloudflared/
sudo cp /opt/opc9/vm/cloudflared/config.yml.example /etc/cloudflared/config.yml   # edit UUID + hostnames
cloudflared tunnel route dns opc9 term.example.com
cloudflared tunnel route dns opc9 admin.example.com
sudo cloudflared --config /etc/cloudflared/config.yml service install
```
Then in Cloudflare Zero Trust, add an **Access** policy on `admin.example.com` (your email only). Basic auth stays as a
second layer. Make sure Cloudflare bot-blocking features are off for `term.` if you want scanners through.

## 6. Deploy the website to Render
1. Push this repo to GitHub. Render → **New → Blueprint** → select the repo (uses `render.yaml`, root dir `website`).
2. Set env vars: `TERMINAL_URL=https://term.example.com/`, `GATEWAY_INGEST_URL=https://term.example.com/ingest/web`,
   `INGEST_KEY=<same as VM>`, `SITE_URL=https://<your-service>.onrender.com`.
3. After first deploy, put the final Render URL into `FRAME_ANCESTORS` on the VM and `sudo systemctl restart opc9-gateway`.

## 7. Reset and recovery
- Manual wipe: `sudo -u opc9 /opt/opc9/vm/scripts/reset.sh` (3 s; all sandbox state is tmpfs and disappears).
- Rebuild with latest Ubuntu patches: `... reset.sh --rebuild`. Timers do a reset every 6 h and a rebuild weekly.
- Crash recovery: `restart: unless-stopped`; ttyd is supervised inside the container; gateway/sampler `Restart=always`.
- Logs survive resets (`/opt/opc9/data/opc9.db`). Back up with `sqlite3 opc9.db ".backup /safe/place.db"`.
- Emergency stop: `cd /opt/opc9/vm && sudo docker compose down`.

## 8. Testing
**Basics:** open the Render URL → `login:` prompt → `root` / `123456789` → `root@opc9:~#`. Wrong password shows
`Login incorrect`.

**Shared processes (two browsers, e.g. normal + private window):**
1. Window A: `sleep 1000 &` then `ps aux | grep sleep`
2. Window B: `ps aux | grep sleep` (A's process is visible) → `pkill -9 sleep`
3. Window A: `jobs` / `ps` shows it gone.

**Shared files:** A: `echo hello > /tmp/shared.txt`; B: `cat /tmp/shared.txt`; B: `rm /tmp/shared.txt`.

**Isolation checks (should all fail or show nothing sensitive):**
```bash
ls /var/run/docker.sock; ls /host 2>&1          # not present
curl -m5 https://example.com                    # fails: no network
curl -m5 http://169.254.169.254/                # fails: no metadata
ping -c1 172.30.0.1                             # fails: host unreachable
ps aux                                          # only container processes
dd if=/dev/zero of=/tmp/x bs=1M count=500       # stops at the 128 MB tmpfs cap
```
Limits: `:(){ :|:& };:` is contained by `pids_limit`; the container stays up. Run it only in your own test.

**On the VM host:**
```bash
docker inspect opc9-sandbox --format 'priv={{.HostConfig.Privileged}} caps={{.HostConfig.CapAdd}} mounts={{len .Mounts}}'
sudo ss -ltnp | grep -E '8080|8081|7681'        # gateway/dash on 127.0.0.1 only; 7681 NOT on the host
sudo iptables -S DOCKER-USER | head
```
**Logging:** open `https://admin.example.com` → sessions, commands, login attempts, paths, web requests, resource usage.
Then run `pkill -9 ttyd` in the sandbox: the terminal drops, ttyd restarts within ~1 s, logs are intact.

## 9. Notes and limits
- **No isolation method is completely secure.** Containers share the host kernel; a kernel or runtime exploit could
  escape. Mitigations here: userns-remap, dropped capabilities, no-new-privileges, default seccomp/AppArmor, read-only
  rootfs, no egress, resource caps, dedicated VM, tight patching, periodic rebuilds. Treat the VM as disposable and
  never put anything valuable on it or on its network.
- **Read-only rootfs:** `/usr`, `/etc`, `/bin` can't be modified; `/root /tmp /home /srv /var/tmp /var/log` are writable
  and shared. This keeps disk use bounded (Docker has no easy per-container disk quota on ext4). Visitors who kill `ttyd`
  or all processes will disconnect others; that is expected and auto-recovers.
- **Command logging is reconstructed from keystrokes** at the gateway (tamper-proof, but approximate: tab completion,
  history recall and pasted multi-line scripts are not expanded). Scripts' contents can be captured by also copying
  `/tmp`, `/root` from the container before resets (`docker cp`) if you want artifacts.
- Login typed before the shell (usernames/passwords) is logged. Don't invite real credentials; the page says so.
- **Scanner reach:** because the VM has no open ports, internet-wide IP port scanners see nothing. Only hostname-driven
  crawlers/bots (via DNS, certificate transparency, sitemap, search indexes) will find the Render site and `term.` host.
  That is deliberate and in line with passive discoverability.
- **Legal/ethical:** state clearly that the service is a monitored research honeypot (the `/about` page does). IP addresses
  and keystrokes can be personal data; set a retention period and check the rules where you operate. Do not use the
  honeypot to attack or "hack back" at visitors. Outbound traffic from the sandbox is blocked by design.
- User-agent strings are client-supplied; the dashboard shows them verbatim and makes no bot-identity claims.
- The login accepts only `root` / `123456789`. That password is public and unrelated to any real system. Never reuse it.
