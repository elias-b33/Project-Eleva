# Project Eleva (`ELV`) — Public Experimental Testnet Deployment Guide

Deploy a live 4-node **Tendermint BFT** post-quantum testnet (**NIST FIPS 204 ML-DSA-87** + **SHA-384**) with automatic **HTTPS / WSS** and a free **Vercel Block Explorer** in ~5 minutes.

> **EXPERIMENTAL RESEARCH TESTNET DISCLAIMER**
> Project Eleva is experimental research software intended **strictly for testnet / devnet evaluation**.
> - Testnet `ELV` (`telv1…` addresses) carries **zero real-world monetary value**.
> - The 4-node Docker testnet generates **random validator and faucet keys on first start** (`elevad testnet-init`) and stores them in password-encrypted keystores on the VPS. All four validators run on one host, so whoever controls the VPS controls the testnet. The software has **not** undergone an external third-party security audit.
> - `MainnetReserved` is not launched. **Never** represent testnet funds as real value or deploy this stack for production custody.

---

## Architecture Overview

```text
  Users / Wallets / Vercel Explorer (apps/explorer)
               │  HTTPS (REST /api/v1/*, JSON-RPC /rpc, /health)
               │  WSS   (WebSocket /ws live events)
               ▼
  ┌──────────────────────────────────────────────────────────┐
  │  Ubuntu 24.04 VPS (UFW: 22, 80, 443, 9000/tcp ONLY)      │
  │                                                          │
  │  ┌────────────────────────────────────────────────────┐  │
  │  │  Caddy v2 (eleva-caddy, 172.28.0.20)               │  │
  │  │  • Ports 80/443 (Auto Let's Encrypt TLS + WSS)     │  │
  │  │  • 64 KB request body cap + HSTS / security headers│  │
  │  └────────────────────────┬───────────────────────────┘  │
  │                           │ Private Docker Bridge        │
  │                           │ (172.28.0.0/24 — RPC 8545    │
  │                           │  never exposed to host)      │
  │                           ▼                              │
  │  eleva-node-0 (172.28.0.10, P2P 9000/tcp public)         │
  │     ├── eleva-node-1 (172.28.0.11)                       │
  │     ├── eleva-node-2 (172.28.0.12)                       │
  │     └── eleva-node-3 (172.28.0.13)                       │
  │  4 Validators · Quorum = 3 · ML-DSA-87 QCs · redb vols   │
  └──────────────────────────────────────────────────────────┘
```

---

## Step 1: Provision an Ubuntu 24.04 VPS & Point DNS (~1 min)

### 1.1 Create the VPS
Provision a small **Ubuntu 24.04 LTS** cloud server from any provider (Hetzner, DigitalOcean, Vultr, Linode/Akamai, AWS Lightsail, etc.):
- **CPU / RAM:** `2 vCPU / 4 GB RAM` (typically **\$10–\$20/month**, or ~\$5–\$10/month on Hetzner)
- **Disk:** `40 GB+ SSD` (for Rust release build cache + persistent `redb` ledger volumes)
- **SSH access:** Add your SSH public key during creation.

Note the VPS's public IPv4 address (for example, `203.0.113.42`).

### 1.2 Create the DNS `A` Record
In your domain registrar / DNS provider (Cloudflare, Namecheap, Route 53, Porkbun, etc.), add an **`A` record**:

| Type | Name / Host | Value / Target | Proxy Status | TTL |
| --- | --- | --- | --- | --- |
| `A` | `rpc.testnet` *(yields `rpc.testnet.yourdomain.com`)* | `<YOUR_VPS_PUBLIC_IP>` | **DNS Only** (gray cloud if using Cloudflare) | Auto / 300s |

> **Tip:** If you use Cloudflare, set the record to **DNS Only (unproxied)** so Caddy can issue Let's Encrypt TLS certificates directly and terminate WebSocket (`/ws`) traffic cleanly without Cloudflare proxy limits.

Verify DNS propagation from your local machine before continuing:

```bash
dig +short A rpc.testnet.yourdomain.com
# Expected output: <YOUR_VPS_PUBLIC_IP>
```

---

## Step 2: Configure Firewall & Launch the 4-Node Testnet (~2 min)

SSH into your VPS:

```bash
ssh root@<YOUR_VPS_PUBLIC_IP>
```

### 2.1 Lock Down the Firewall First (UFW)
Allow **only** SSH (`22/tcp`), HTTP/HTTPS (`80/tcp`, `443/tcp`, `443/udp`), and libp2p P2P (`9000/tcp`):

```bash
apt-get update && apt-get install -y ufw git curl ca-certificates
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow 80/tcp comment 'Caddy ACME HTTP-01 + HTTPS redirect'
ufw allow 443/tcp comment 'Caddy HTTPS + WSS'
ufw allow 443/udp comment 'Caddy HTTP/3 QUIC (optional)'
ufw allow 9000/tcp comment 'Eleva validator-0 libp2p P2P'
ufw --force enable
ufw status verbose
```

> **Why raw RPC port `8545` stays safe:** Docker can bypass UFW for published ports, so `deploy/docker-compose.public-testnet.yml` intentionally **never publishes port `8545`** to the host. All RPC/WS traffic must pass through Caddy on `443` with TLS and the 64 KB body limit.

### 2.2 Install Docker Engine & Docker Compose Plugin
If Docker is not already installed on your Ubuntu 24.04 VPS:

```bash
curl -fsSL https://get.docker.com | sh
docker --version
docker compose version
```

### 2.3 Clone the Repository & Configure `deploy/.env`

```bash
git clone <YOUR_ELEVA_REPO_URL> eleva
cd eleva
cp deploy/.env.example deploy/.env
```

Edit `deploy/.env` and replace the placeholder domain with your real DNS hostname (bare hostname only — **no** `https://`, **no** trailing slash):

```env
ELEVA_RPC_DOMAIN=rpc.testnet.yourdomain.com
RUST_LOG=info
# Browser origins allowed to send write requests (tx submit, faucet); see below.
ELEVA_RPC_CORS_ORIGINS=https://your-explorer.vercel.app
```

**RPC settings passed to the nodes** (by `deploy/docker-compose.public-testnet.yml`):

| Variable | Set where | Value / meaning |
| --- | --- | --- |
| `ELEVA_RPC_CORS_ORIGINS` | `deploy/.env` | Comma-separated `http(s)://` origins (no trailing slash) whose browser pages may send **write** requests (`POST`: transaction submit, faucet). Leave it empty to allow only loopback origins; reads (`GET`, WebSocket) are open to every origin either way. Set it to your explorer's URL (e.g. the Vercel URL from Step 3) if visitors should use the faucet or submit transactions from the hosted explorer. `*` allows any origin and is not recommended. |
| `ELEVA_RPC_TRUSTED_PROXIES` | compose file | `172.28.0.20`, Caddy's fixed address on the bridge network. The nodes take the client IP from `X-Forwarded-For` only when the request comes from this address, so per-client request, transaction and faucet budgets apply to real visitors instead of all visitors sharing Caddy's budget. If you change Caddy's `ipv4_address`, change this value too; never list addresses untrusted clients can connect from. |

After changing `deploy/.env`, recreate the nodes so they pick up the new value: `docker compose -f deploy/docker-compose.public-testnet.yml up -d`.

### 2.4 Create the Keystore Passwords (Docker Secrets)

Validator and faucet keys are generated randomly by the one-shot `eleva-init` service on first start and saved as **password-encrypted keystores** in the `eleva-keys` Docker volume. The passwords are read from Docker secrets (files under `deploy/secrets/`, which git ignores) — never from command-line arguments:

```bash
umask 077 && mkdir -p deploy/secrets
openssl rand -base64 32 > deploy/secrets/validator_password.txt
openssl rand -base64 32 > deploy/secrets/faucet_password.txt
# The node containers run as uid 10001 and must be able to read the secrets:
sudo chown 10001:10001 deploy/secrets/validator_password.txt deploy/secrets/faucet_password.txt
sudo chmod 0400 deploy/secrets/validator_password.txt deploy/secrets/faucet_password.txt
```

Back up both password files **and** the `eleva-keys` volume: without them the validators cannot restart with the same keys.

`eleva-init` runs `elevad testnet-init --out-dir /keys --validator-count 4 --faucet-allocation-elv 1000000 --skip-if-exists`, which writes:

| File (in the `eleva-keys` volume) | Contents |
| --- | --- |
| `validator-<i>.keystore.json` | Random ML-DSA-87 validator key `i`, encrypted (Argon2id + AES-256-GCM), file mode `0600` |
| `faucet.keystore.json` | Random faucet key, encrypted; genesis allocation bounded to 1,000,000 ELV (max 10,000,000) |
| `testnet-genesis.json` | Chain id, genesis timestamp, validator **public keys** and addresses, allocations — no secrets |

Each validator then starts with `elevad testnet --genesis-file /keys/testnet-genesis.json --validator-keystore /keys/validator-<i>.keystore.json --validator-password-file /run/secrets/validator_password` (node 0 additionally loads the faucet keystore). Later restarts reuse the existing key material.

> **Multi-operator testnets:** to run validators on different machines, run `elevad testnet-init` once, give each operator only their own `validator-<i>.keystore.json` (and its password), and share `testnet-genesis.json` with everyone.

> **P2P identity and connection limits:** each node keeps its libp2p transport key in `/data/p2p-identity.key` (mode `0600`), so its `PeerId` (printed at start-up) survives restarts. Every validator lists the other validators as `--bootnode`s; bootnodes (and any `--reserved-peer <PeerId>`) always get a reserved connection slot, at most 4 inbound connections are accepted per remote IP, and gossip is only relayed after the node has validated it (peers relaying invalid messages lose gossipsub score). Deleting a node's data volume also resets its `PeerId`.

> **Legacy deterministic keys:** `elevad testnet --validator-index <i>` still exists for local experiments, but its keys are derivable from public source code. It refuses to start unless the P2P listener is a loopback address, or `--insecure-deterministic-keys-on-public-network` is passed. Never use it for a reachable testnet.

### 2.5 Build & Launch the 4-Node Tendermint BFT Testnet + Automatic HTTPS/WSS

Run from the **repository root**:

```bash
docker compose -f deploy/docker-compose.public-testnet.yml up -d --build
```

> **Note:** The first build compiles `elevad` and `eleva-cli` in release mode inside Docker (`docker/Dockerfile`) and takes a few minutes depending on VPS CPU. Subsequent restarts reuse the compiled image and start in seconds.

Confirm `eleva-init` exited with code `0` and the 5 long-running containers (`eleva-node-0`..`eleva-node-3` and `eleva-caddy`) report **`healthy`**:

```bash
docker compose -f deploy/docker-compose.public-testnet.yml ps
```

Inspect Caddy TLS certificate issuance and BFT block finalization logs:

```bash
docker compose -f deploy/docker-compose.public-testnet.yml logs -f caddy eleva-node-0
```

Press `Ctrl+C` to stop tailing logs (containers remain running in the background).

---

## Step 3: Deploy the Block Explorer for Free on Vercel (~1 min)

`apps/explorer` includes a preconfigured [`apps/explorer/vercel.json`](../apps/explorer/vercel.json) targeting Next.js 16 with hardened browser security headers (`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: DENY`).

1. Push your repository to GitHub, GitLab, or Bitbucket.
2. Open [vercel.com/new](https://vercel.com/new) and **Import** the repository.
3. Configure the project settings:
   - **Framework Preset:** `Next.js` (auto-detected)
   - **Root Directory:** click **Edit** and select `apps/explorer`
4. Expand **Environment Variables** and add:

   | Key | Value | Environments |
   | --- | --- | --- |
   | `NEXT_PUBLIC_ELEVA_RPC_URL` | `https://rpc.testnet.yourdomain.com` | Production, Preview, Development |

5. Click **Deploy**.
6. If visitors should use the faucet or submit transactions from the hosted explorer, add its URL (e.g. `https://your-explorer.vercel.app`) to `ELEVA_RPC_CORS_ORIGINS` in `deploy/.env` on the VPS and run `docker compose -f deploy/docker-compose.public-testnet.yml up -d`. Without it, the nodes reject cross-origin write requests from the explorer with HTTP 403 (reads still work).

Once deployed, open your `*.vercel.app` (or custom domain) Explorer URL:
- The Explorer automatically connects over HTTPS to `https://rpc.testnet.yourdomain.com/api/v1/*`.
- It automatically upgrades to live WebSocket streaming at `wss://rpc.testnet.yourdomain.com/ws` for real-time `NewBlock` and `PendingTx` updates.
- Visitors can also paste custom endpoints into the header **RPC Endpoint Switcher** (or reset back to your public default).

---

## Step 4: Verify Live HTTPS, Live WSS & Security Hygiene (~1 min)

Run these checks from your local computer (not the VPS) to verify public reachability end-to-end.

### 4.1 Verify HTTPS Health & Security Headers

```bash
curl -iS https://rpc.testnet.yourdomain.com/health
```

Confirm:
- `HTTP/2 200` with a valid Let's Encrypt certificate
- `strict-transport-security`, `x-content-type-options: nosniff`, `x-frame-options: DENY`
- JSON payload showing `"status":"ok"`, `"network":"Testnet"`, and live `"tip_height"`.

### 4.2 Verify Live Chain Status (`/api/v1/status`) & JSON-RPC 2.0 (`/rpc`)

```bash
curl -fsS https://rpc.testnet.yourdomain.com/api/v1/status | python3 -m json.tool
```

Confirm:
- `"network": "Testnet"`
- `"active_peers"` is `3` (all 4 BFT validators peered)
- `"tip_height"` advances steadily every few seconds as Tendermint BFT finalizes blocks with ML-DSA-87 QCs.

Verify JSON-RPC 2.0 on `/rpc`:

```bash
curl -fsS -X POST https://rpc.testnet.yourdomain.com/rpc \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"eleva_getStatus","params":{}}'
```

### 4.3 Verify Live WebSocket Event Stream (`wss://.../ws`)

Using **Node.js 22+** (zero extra installs):

```bash
node -e '
const ws = new WebSocket("wss://rpc.testnet.yourdomain.com/ws");
ws.addEventListener("open", () => console.log("Connected to live Eleva WSS stream"));
ws.addEventListener("message", (ev) => { console.log("Event:", ev.data); ws.close(); });
ws.addEventListener("error", (err) => { console.error("WS error:", err); process.exit(1); });
'
```

*(Alternatively, using `wscat`: `npx --yes wscat -c wss://rpc.testnet.yourdomain.com/ws`.)*

Within a few seconds, you should receive a live JSON `{"type":"NewBlock", ...}` frame!

### 4.4 Verify Anti-DoS 64 KB Body Cap & Edge 404 Filtering

```bash
# Unmapped paths should be rejected at Caddy with HTTP 404:
curl -s -o /dev/null -w "%{http_code}\n" https://rpc.testnet.yourdomain.com/wp-admin
# Expected: 404

# Oversized payloads (> 64 KB) should be rejected at Caddy with HTTP 413:
python3 -c 'print("A" * 70000)' | curl -s -o /dev/null -w "%{http_code}\n" \
  -X POST https://rpc.testnet.yourdomain.com/rpc \
  -H "Content-Type: application/json" --data-binary @-
# Expected: 413
```

---

## Security Hygiene Checklist

- [ ] **Firewall (UFW):** Only ports `22/tcp`, `80/tcp`, `443/tcp` (+ optional `443/udp`), and `9000/tcp` are open. Port `8545` is **never** publicly exposed.
- [ ] **SSH hardening:** Disable password SSH login (`PasswordAuthentication no` in `/etc/ssh/sshd_config`) and use SSH keys only.
- [ ] **Automatic OS updates:** Enable `unattended-upgrades` (`apt-get install -y unattended-upgrades && dpkg-reconfigure -f noninteractive unattended-upgrades`).
- [ ] **Log & resource caps:** Already enforced in `deploy/docker-compose.public-testnet.yml` (`mem_limit`, `cpus`, and JSON log rotation `20m × 5` per container).
- [ ] **Faucet & rate limits:** `eleva-rpc` enforces per-client request, transaction and faucet budgets (keyed on the real client IP via `ELEVA_RPC_TRUSTED_PROXIES` = Caddy's address), per-address and per-client faucet cooldowns, a global daily faucet cap, and a 64 KiB body cap, backed by Caddy's edge 64 KB cap.
- [ ] **Browser write origins:** `ELEVA_RPC_CORS_ORIGINS` lists only origins you operate (your explorer), not `*`.
- [ ] **Key material:** `deploy/secrets/*.txt` are owned by uid `10001`, mode `0400`, and backed up together with the `eleva-keys` volume. Never commit them.
- [ ] **Experimental disclaimer:** Clearly communicate to all testnet users that this is an experimental research testnet with zero real monetary value, all of whose validators are operated from a single host.

---

## Day-2 Operations & Troubleshooting

| Task | Command (run from repository root on the VPS) |
| --- | --- |
| Check container health | `docker compose -f deploy/docker-compose.public-testnet.yml ps` |
| Tail live BFT & proxy logs | `docker compose -f deploy/docker-compose.public-testnet.yml logs -f --tail=100` |
| Restart stack (keeps chain + TLS certs) | `docker compose -f deploy/docker-compose.public-testnet.yml restart` |
| Rebuild after `git pull` (keeps chain + TLS certs) | `docker compose -f deploy/docker-compose.public-testnet.yml up -d --build` |
| Validate compose config | `docker compose -f deploy/docker-compose.public-testnet.yml config -q` |
| Wipe chain state & reset testnet (**destructive**) | `docker compose -f deploy/docker-compose.public-testnet.yml down -v` *(note: also deletes the `eleva-keys` validator/faucet keystores — a fresh random validator set and genesis are generated on the next start — and clears the `caddy-data` TLS cert cache)* |

### Common Issues

- **`eleva-init` or a node exits with a password / permission error:** the secret files must exist at `deploy/secrets/validator_password.txt` and `deploy/secrets/faucet_password.txt`, be readable by uid `10001`, and contain the same passwords that were used when the keystores were first generated.
- **A node exits with "no stored quorum certificate for finalized block":** its ledger was written by an older `elevad` that kept QCs only in memory. Stop the node, remove its data volume, and let it resync from the other validators.
- **A node exits with "unsupported consensus WAL format: ... v1":** the BFT WAL (`/data/bft.wal`) was written by an older `elevad`, and so was the ledger (which lacks stored QCs). Upgrade one validator at a time: stop it, remove its data volume, and restart it so it resyncs from the others. Never delete only the WAL of a node that keeps its ledger — it would forget the votes it already cast at the current height.

- **HTTPS certificate fails to issue:** Confirm `dig +short A <ELEVA_RPC_DOMAIN>` returns your VPS public IP, ports `80/tcp` and `443/tcp` are open in both UFW and your cloud provider's security group, and Cloudflare proxying (orange cloud) is disabled. Check `docker compose -f deploy/docker-compose.public-testnet.yml logs caddy`.
- **Explorer shows "Offline / Disconnected":** Verify `NEXT_PUBLIC_ELEVA_RPC_URL` in Vercel is set to `https://rpc.testnet.yourdomain.com` (with `https://` — browsers block mixed `http://` requests from an `https://` Vercel origin), then trigger a Vercel redeploy so Next.js bakes the updated `NEXT_PUBLIC_*` variable into the client bundle.
- **Want to expose read-only validators `node-1`..`node-3`?** See the ready-to-uncomment read-only templates at the bottom of [`deploy/Caddyfile`](./Caddyfile).
