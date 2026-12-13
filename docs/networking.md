# Strata Host & Sandbox Networking

Strata implements isolated sandbox networking on Linux using **pure L3 routed point-to-point veth pairs anchored on dummy L3 interface `strata0`** (per [ADR-0011](adr/0011-l2-isolation-design.md)).

## Topology (ADR-0011)

- **Gateway dummy interface (`net.bridge`, default `strata0`):**
  Created on `stratad` startup as a Linux `dummy` L3 device holding `<gatewayIP>/32` (default `10.88.0.1/32` derived from `net.cidr`, default `10.88.0.0/16`). IPv6 is disabled on `strata0`.
  Using a dummy L3 device avoids creating a shared Layer-2 broadcast domain and eliminates any dependency on `br_netfilter` or `proxy_arp`.
- **Per-sandbox `/32` P2P veth & network namespace:**
  Each running sandbox receives:
  - Dedicated named network namespace `strata-<sandbox_id>` under `/run/netns/`.
  - Dedicated unbridged veth pair `st-<12hex>` (host, deterministic SHA-256 prefix matching Linux 15-char `IFNAMSIZ`) `<->` `eth0` (sandbox `netns`).
  - Deterministic unicast locally-administered MAC addresses on both endpoints, `rp_filter=1`, `arp_accept=0`, `route_localnet=0`, and permanent static ARP neighbors (`nud permanent`) in both directions.
  - IPv6 disabled on both host veth and inside the sandbox netns (`disable_ipv6=1`).
  - Per-netns `net.ipv4.ping_group_range = 0 2147483647` configured by `stratad` as root before container start so unprivileged sandbox users can run `ping` without `CAP_NET_RAW`.

## Persistent IPAM

- `net.cidr` (IPv4 `/8`..`/28`, default `10.88.0.0/16`) reserves `.0` (network), `.1` (gateway/DNS), and broadcast.
- Sandboxes receive a stable IPv4 address from SQLite table `ipam` (and mirrored on `sandboxes.ip_addr`) at sandbox creation.
- Assigned IPs **persist across stop, restart, freeze, and soft delete** and are **never released or reused** until hard `DELETE ...?purge=true` removes both the database row and on-disk sandbox directory.

## Host-Local Forwarding DNS Resolver

- `stratad` starts a pure-Go UDP + TCP DNS forwarder bound **exclusively** to `<gatewayIP>:53` (default `10.88.0.1:53`, never `0.0.0.0:53`).
- Queries from any source outside the allocatable sandbox subnet range are silently dropped.
- Valid queries are rate-limited per sandbox IP via a token bucket and forwarded sequentially to `net.dns_upstreams`.
- Each sandbox's bind-mounted `/etc/resolv.conf` points exclusively to `<gatewayIP>`.

## Reversible `net.ipv4.ip_forward`

- On `InitHost`, `stratad` records the prior value of `/proc/sys/net/ipv4/ip_forward` and enables `1` if needed for routed outbound NAT.
- On clean daemon shutdown (`Close`) with zero active sandboxes remaining, `stratad` stops the DNS listener, removes `strata0`, and restores the original `net.ipv4.ip_forward` value.
- `Controller.Reconcile` and `net.Manager.Reconcile` sweep any leftover `sandbox_net` rows, orphan `/run/netns/strata-*` namespaces, and orphan `st-*` veth devices after a `SIGKILL` crash, and reconcile `table inet strata` (removing it when zero sandboxes remain active).

## Firewall Policy (`table inet strata`) & Host Coexistence

`internal/nft` owns **exclusively** `table inet strata` and updates it atomically via `nft -f -` (`add table inet strata` + `delete table inet strata` + fresh table definition). Global `flush ruleset` is never called, and foreign host firewall tables (e.g., UFW, Docker, operator nftables) are never modified.

- **`set strata_veths`:** Dynamic interface set listing active `st-*` host veth devices.
- **`chain prerouting` (`priority -150`):**
  - Drops non-IPv4 packets (`meta nfproto != ipv4`) from any `@strata_veths` interface.
  - Enforces strict per-veth anti-spoofing (`ether saddr != <peerMAC>` and `ip saddr != <sandboxIP>`).
  - Enforces per-sandbox new-connection rate limiting (`limit rate over <abuse.conn_rate_per_s>/second`) and concurrent conntrack caps (`ct state new add @strata_connlimit { ip saddr ct count over <max_conntrack> }`).
- **`chain input` (`priority -10`):**
  - Drops all sandbox-to-host traffic except `established,related` and DNS queries to `<gatewayIP>:53` (UDP/TCP).
- **`chain forward` (`priority -10`):**
  - Allows `established,related` return packets.
  - Drops sandbox-to-sandbox forwarding (`iifname @strata_veths oifname @strata_veths drop`).
  - Drops `net.blocked_ports` (default TCP/UDP `25, 465, 587` to block SMTP spam) before any allow rules.
  - Permits `net.allow_private` CIDRs only toward non-sandbox egress (`oifname != @strata_veths`).
  - Drops private, loopback, CGNAT, multicast, reserved, and cloud-metadata IPv4 ranges (`169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`).
  - Accepts remaining public internet egress (`oifname != @strata_veths`).
- **`chain postrouting` (`priority 100 / srcnat`):**
  - Masquerades outbound sandbox internet traffic (`ip saddr <net.cidr> oifname != @strata_veths masquerade`).

## Bandwidth Shaping (`tc`) & Live Limit Updates

- Each sandbox's `limits.net_egress_kbps` is enforced symmetrically on its host veth via `tc`:
  - Egress toward sandbox: `tc qdisc replace dev <veth> root tbf rate <kbps>kbit burst <burst> latency 50ms`
  - Ingress from sandbox: `tc qdisc replace dev <veth> ingress` + `u32` police filter at `<kbps>kbit` with `drop`.
- `PATCH /v1/sandboxes/{id}` with updated `limits.net_egress_kbps` invokes `net.Manager.ApplyLimits` -> `nft.Manager.UpdateBandwidth` live without restarting the container (running outside the SQLite update transaction with compensating rollback on failure).

## Port Discovery & TCP-over-WebSocket Tunneling

- **Discovery (`GET /v1/sandboxes/{id}/ports`):**
  - Resolves the sandbox's verified `strata-init` PID 1 via `runtime.Controller.VerifiedInitPID` (checking DB state, live driver status, `/proc/<pid>/comm == "strata-init"`, and `/proc/<pid>/cmdline` argv0/flags) and reads `/proc/<pid>/net/tcp` and `/proc/<pid>/net/tcp6` (filtering `st == 0A` `LISTEN` sockets, little-endian IPv4/IPv6 decoding).
- **Tunnel (`GET /v1/sandboxes/{id}/ports/{port}/tunnel`):**
  - Strictly resolves the dial IP **only** from the sandbox's persisted `ip_addr` database record (rejecting loopback/link-local/unspecified/IPv6 and rejecting client query override attempts such as `?host=`, `?ip=`, `?target=`). Port is validated within `1..65535`.
  - Protected by dial timeouts (`5s`), per-sandbox concurrent tunnel cap (`16`, HTTP `429`), idle timeout (`5m` default, configurable up to `1h`), bidirectional token-bucket rate limits (`10 MiB/s` default) with backpressure, TCP `CloseWrite` half-close propagation on clean WS close, debounced `last_activity_at` updates, and immediate teardown via `runtime.Controller.RegisterStopHook(portsSvc.CloseSandbox)` on sandbox stop.
  - Because `nft` `chain input` accepts `ct state established,related` while trailing-dropping new packets from `@strata_veths`, **host-initiated** tunnels into `<sandboxIP>:<port>` succeed while **sandbox-initiated** connections to host sockets (other than `<gwIP>:53`) remain blocked.

## Configuration & Related Docs

- Configurable knobs (`net.bridge`, `net.cidr`, `net.dns_upstreams`, `net.blocked_ports`, `net.allow_private`, `abuse.conn_rate_per_s`) are documented in [`docs/configuration.md`](configuration.md).
- Isolation verification results (L3 peer drop, ARP spoofing, broadcast, host services, metadata `169.254.169.254`, SMTP ports, raw sockets) are recorded in [`docs/security.md`](security.md) and [`docs/runtime.md`](runtime.md).
