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
- `Controller.Reconcile` and `net.Manager.Reconcile` sweep any leftover `sandbox_net` rows, orphan `/run/netns/strata-*` namespaces, and orphan `st-*` veth devices after a `SIGKILL` crash.
