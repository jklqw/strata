# Strata Local Web Test Console (`strata-console`)

> **WARNING — DEV/TEST TOOL ONLY:** `strata-console` is a local developer test harness for exercising `stratad` in a browser. Strata itself has no UI by design (Hearth will replace this in a separate repository). **Never expose `strata-console` beyond localhost.**

## Architecture & Security Model

- **Separate unprivileged binary (`cmd/strata-console`):** never compiled into or served by `stratad`. `stratad` continues to serve zero HTML.
- **Thin authenticated proxy:** talks to `stratad` solely via `pkg/client.Client` (`unix://` socket or mTLS TCP + optional daemon bearer token file). The browser never receives daemon credentials; browser `Cookie` and `X-CSRF-Token` headers are stripped before forwarding.
- **Loopback only:** `--listen` refuses any non-loopback address (`0.0.0.0`, `::`, LAN IPs, external hostnames). Default: `127.0.0.1:8088`.
- **One-time startup token & session cookie:** 32 random bytes (64 hex chars) generated at startup, printed once to stdout, and written atomically to a `0600` file (`$XDG_RUNTIME_DIR/strata-console.token` or `--token-file`). Exchanged **once** using `subtle.ConstantTimeCompare` for an `HttpOnly`, `SameSite=Strict` session cookie with configurable expiry (`--session-ttl`, default `12h`). Failed logins are rate-limited (10 per minute per IP → `429`).
- **CSRF, DNS rebinding, and CSWSH protection:**
  - Every mutating request requires `X-CSRF-Token` matching the session token (constant-time check).
  - `Host` header is strictly limited to `127.0.0.1:<port>`, `localhost:<port>`, or `[::1]:<port>`.
  - `Origin` header is checked on every mutating request and **required** on every WebSocket terminal upgrade.
- **Strict CSP & XSS defense:**
  - `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; ...; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`
  - `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`.
  - Proxied `text/html` responses from the daemon are downgraded to `text/plain`.
  - All UI rendering uses Go `html/template` + DOM `createElement`/`textContent` (no `innerHTML`, `outerHTML`, `document.write`, or inline scripts/styles).
- **Vendored offline assets:** `@xterm/xterm` and `@xterm/addon-fit` are vendored under `cmd/strata-console/static/vendor/` and embedded with `go:embed`; checksums and licenses live in `third_party/` and are verified in `go test ./cmd/strata-console/...`.
- **Audit logging:** every proxied mutating call logs method, path, status, remote IP, and duration (never secrets or request bodies).
- **Typed confirmations:** dangerous actions (evict, delete/purge, restore, clone, GC run/unknown purge, rebase apply) require typing an exact confirmation phrase and display what data could be lost.

### Honest Limits
- HTTP on loopback is unencrypted (safe only for local loopback or SSH port-forwarding).
- Anyone who can read your terminal output or the `0600` token file before first login can sign in.
- The console is designed for single-operator dev testing, not multi-tenant production exposure.

## How to Run

### Option 1: Inside the `strata-dev` Lima VM (recommended)
> **Note:** `deploy/vm/lima.yaml` forwards `127.0.0.1:8088` (host) → `127.0.0.1:8088` (VM). If your VM was created before that forward was added, restart or recreate it once (`./scripts/vm.sh down && ./scripts/vm.sh up`).

```bash
./scripts/dev-console.sh
```
This builds all binaries, starts `stratad` with a dev config (`localfs` blob store + auto-created `0600` master key, isolated `data_dir=/var/lib/strata/dev-console/data`), starts `strata-console`, warns if no images are registered yet, and prints the one-time login URL. To also start building images in the background automatically:
```bash
./scripts/dev-console.sh --build-images
```
To build images separately and monitor progress (~15–25 min total inside the VM):
```bash
./scripts/dev-images.sh         # starts in background inside strata-dev
./scripts/dev-images.sh status  # check status & tail /run/strata-dev-console/dev-images.log
```
To stop both console and dev daemon:
```bash
./scripts/dev-console.sh stop
```

### Option 2: Host-native (when `stratad` runs on this Linux host)
```bash
make console
./bin/strata-console --listen 127.0.0.1:8088 --daemon unix:///run/strata/strata.sock
```
Open the printed `http://127.0.0.1:8088/login?token=...` URL (or paste the token from the `0600` file shown at startup).

## 15-Minute Test Walkthrough Checklist

- [ ] **0. Build Images (first run only, ~15–25 min):** Run `./scripts/dev-images.sh` (or `./scripts/dev-console.sh --build-images`). It builds `ubuntu-24.04@1.0.1` (~11–20 min) plus the 5 toolchain layers (`go`, `node-lts`, `python-3.12`, `jdk-21`, `rust`, ~4–8 min) into `/var/lib/strata/dev-console/data` only (idempotent; skips verified layers). Monitor progress with `./scripts/dev-images.sh status` or `./scripts/vm.sh exec sudo tail -f /run/strata-dev-console/dev-images.log`.
- [ ] **1. Login:** Open the printed `http://127.0.0.1:8088/login?token=...` URL. Confirm you land on **Dashboard** and see host specs + live green **Events: live** indicator.
- [ ] **2. Doctor & Images:** Open **Doctor** (checks from `/v1/host`) and **Images & Layers** (confirm `ubuntu-24.04@1.0.1` is listed).
- [ ] **3. Create Sandbox:** Click **+ Create Sandbox** (`name=demo`, `username=alice`, `image=ubuntu-24.04@1.0.1`, defaults). Confirm validation errors display inline if you test an invalid name.
- [ ] **4. Start & Terminal:** Click **Start**, switch to **Terminal & Exec**, click **Connect**, and run:
  `sudo apt-get update && sudo apt-get install -y jq`
- [ ] **5. Files (Home API):** Switch to **Files (Home)**, click **New File**, save `hello.txt` with some text. Switch back to **Terminal** and confirm `cat ~/hello.txt` matches. Try editing it twice to verify `ETag`/`If-Match` conflict handling.
- [ ] **6. Overview & Usage:** Open **Overview & Limits**, inspect disk/checkpoint usage, quota, and listening ports. Adjust a limit and click **Save Limits**.
- [ ] **7. Checkpoint:** Open **Checkpoints**, pick `system + home`, add label `v1`, click **Create Checkpoint**.
- [ ] **8. Make Changes & Diff:** In **Terminal**, create/edit a file in `/home/alice` and `/etc`. Open **Diff** and click **Load Diff** for both `system` and `home`.
- [ ] **9. Evict & Hydrate:** Click **Evict** (type confirmation), verify sandbox moves to `cold`. Click **Start** (auto-hydrates) and confirm `jq --version` and `~/hello.txt` are intact.
- [ ] **10. Clone:** On **Checkpoints**, enter a clone name and click **Clone Sandbox** (confirm). Verify the cloned sandbox appears on **Dashboard**.
- [ ] **11. GC Dry-Run:** Open **GC & Blobs**, click **Dry-Run**, and inspect candidate counts and `unknown_blobs`.
- [ ] **12. Cleanup:** Open each test sandbox, click **Purge** (type `PURGE <name>`), and verify it is removed cleanly.

## 10-Minute Phase S5 Walkthrough (Idle, OOM, Capacity)

- [ ] **1. Short idle policy:** Open a running sandbox → **Overview & Limits**, set `stop_after_s=120`, click **Save Limits & Idle Policy**. Leave idle; confirm final checkpoint runs and state becomes `stopped` (with `idle.stopped` in **Events**). Click **Start** to verify data is intact.
- [ ] **2. OOM diagnostics:** In **Terminal & Exec**, run a memory allocation beyond `memory_mb` (e.g., `python3 -c 'a = bytearray(2 * 1024**3); a[::4096] = b"x" * (len(a)//4096)'`). Check **Overview & Limits → OOM Events** and confirm `sandbox.oom` appears.
- [ ] **3. Capacity & error UX:** Inspect **Dashboard** host capacity & RAM/disk bars. Attempt to start sandboxes beyond host memory budget and confirm the console shows a human-readable `capacity_exceeded` message with `Stop one of these:`, raw `code`, and `request_id`.
- [ ] **4. Non-running tab guards:** With a sandbox `stopped` or `cold`, open **Terminal & Exec**, **Files (Home)**, and **Ports**; confirm controls are disabled and the **Start sandbox** / **Hydrate** banner appears.
