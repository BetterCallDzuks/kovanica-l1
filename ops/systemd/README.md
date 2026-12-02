# Kovanica Systemd Service Units

Production systemd unit definitions and environment templates for Kovanica node and seed services.

## Unit Files

* **`kovanica-node.service`**: Standard full node, mining worker, and **embedded JSON-RPC 2.0 / WebSocket server** (`127.0.0.1:8545` / `8546`).
  * *Why there is no `kovanica-rpc.service`:* `kovanica-rpc` is a library crate served in-process by `kovanica-node`, not a standalone binary. Public RPC access is fronted by nginx over loopback with `KOVANICA_RPC_AUTH` enforced on write methods.
* **`kovanica-node-ondemand.socket` / `kovanica-node-ondemand.service`**: Opt-in socket-activated, scale-to-zero units for local/dev/personal RPC nodes (`KOVANICA_MINING_ON_DEMAND=true`, `KOVANICA_IDLE_SHUTDOWN_SECS=300`; node adopts `LISTEN_FDS` and exits cleanly when idle).
* **`kovanica-seed@.service`**: Multi-instance template for seed node operators (`systemctl start kovanica-seed@1`).
* **`kovanica-indexer.service`**: Standalone block & transaction indexer daemon (`127.0.0.1:8787`, reads `/etc/kovanica/kovanica-indexer.env`).
* **`kovanica-faucet.service`**: Rate-limited testnet faucet service (reads `/etc/kovanica/kovanica-faucet.env`).
* **`kovanica-stratum.service`**: Stratum V1 mining gateway (`0.0.0.0:3333`, metrics on `127.0.0.1:9090`, reads `/etc/kovanica/kovanica-stratum.env`).
* **`kovanica-keeper.service`**: Wave C scheduler keeper bot (reads `/etc/kovanica/kovanica-keeper.env`).
* **`kovanica-web.service`**: Nitro Node.js web portal & explorer built from the separate `kovanica-web` repository (`npm run build:vps` → `/opt/kovanica-web/.output/server/index.mjs`, bound to `127.0.0.1:3000` behind nginx; reads `/etc/kovanica/kovanica-web.env`). If Node is installed at `/usr/local/bin/node`, override `ExecStart` with `sudo systemctl edit kovanica-web.service`.
* **`kovanica.env.example` / `kovanica-indexer.env.example` / `kovanica-web.env.example`**: Example environment templates for `/etc/kovanica/*.env` (install with `chmod 0600`).

## Installation

1. Create system user and data directory:
   ```bash
   sudo useradd --system --home-dir /var/lib/kovanica --shell /usr/sbin/nologin kovanica || true
   sudo install -d -o kovanica -g kovanica /var/lib/kovanica
   sudo install -d -o root -g root -m 0755 /etc/kovanica
   ```

2. Copy unit files to `/etc/systemd/system/`:
   ```bash
   sudo cp ops/systemd/kovanica-node.service /etc/systemd/system/
   sudo cp ops/systemd/kovanica-seed@.service /etc/systemd/system/
   sudo cp ops/systemd/kovanica.env.example /etc/kovanica/kovanica.env
   sudo systemctl daemon-reload
   ```

3. Enable and start:
   ```bash
   sudo systemctl enable --now kovanica-node
   ```

## Live Cutover from Legacy `kvnc-*`

To automate the migration and retirement of legacy `kvnc-*` services and configuration paths:
```bash
sudo bash scripts/cutover-vps-systemd.sh --execute
```
