# ADR-0011: Pure L3 Routed Point-to-Point veth vs Bridged L2 Isolation

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Strata Phase S3 Session C (`S037`/`S038`)
- **Amends:** `AGENTS.md` §9.6 (replaces L2 bridge `strata0` with dummy L3 gateway `strata0` + routed P2P veths)

## Context

Each sandbox runs inside its own Linux network namespace (`netns`) and user namespace (`userns`, ADR-0001). Inside that `userns`/`netns`, container UID `0` retains `CAP_NET_ADMIN` and `CAP_NET_RAW` over its own virtual interface (`eth0`) and can craft raw Ethernet frames (`AF_PACKET`), gratuitous/spoofed ARP packets, arbitrary source MAC/IP addresses, broadcast/multicast traffic, and non-IP EtherTypes (e.g. IPv6 `0x86dd`, LLDP).

Two host-side L2/L3 topologies were evaluated:

1. **Option (a): Shared L2 bridge (`strata0` bridge) with `isolated` port flag + `nft bridge` anti-spoof rules**
   - `bridge link set dev <veth> isolated on` blocks direct FDB/flood switching between two isolated bridge ports, **but** both sandboxes still terminate on a shared L2 broadcast domain (`strata0`).
   - `isolated` alone does **not** prevent a sandbox from flooding broadcast/multicast frames to the bridge interface or poisoning host ARP entries for the gateway IP (`10.88.0.1`), requiring per-veth dynamic rules in an additional `table bridge` (`ether saddr`, `arp saddr ip`, `ip saddr`, EtherType whitelisting).
   - `nftables` `inet` (`forward`/`input`) hooks do **not** inspect L2-switched bridge frames unless the `br_netfilter` kernel module is loaded with `net.bridge.bridge-nf-call-iptables=1` (and `nf_call_arptables`), creating fragile kernel-module and hook-ordering dependencies.

2. **Option (b): Pure L3 routed per-sandbox point-to-point veth (`/32` peer route, dummy L3 anchor `strata0`, no shared L2 domain)**
   - The host interface `net.bridge` (default `strata0`) is created as a **L3 dummy interface** (`ip link add strata0 type dummy`) holding the gateway/DNS IP (e.g. `10.88.0.1/32` derived from `net.cidr`), keeping the interface and host-local DNS listener permanently up across zero running sandboxes while introducing **no L2 bridge and no shared broadcast domain**.
   - Each sandbox gets a dedicated veth pair (`st-<id>` on host `<->` `eth0` in sandbox `netns`), **not** enslaved to any bridge. No `proxy_arp` is enabled.
   - Host side configures an explicit unnumbered point-to-point peer address (`ip addr add 10.88.0.1 peer <sbIP>/32 dev st-<id>`), permanent neighbor entry (`ip neigh replace <sbIP> lladdr <eth0MAC> dev st-<id> nud permanent`), `rp_filter=1`, `arp_accept=0`, `disable_ipv6=1`.
   - Sandbox side (`eth0`) configures `<sbIP> peer 10.88.0.1/32`, `default via 10.88.0.1 dev eth0`, permanent neighbor `10.88.0.1 lladdr <hostVethMAC>` (fallback static ARP resilience), and `disable_ipv6=1`.

## Decision

Adopt **Option (b): Pure L3 routed `/32` point-to-point veths with dummy L3 anchor `strata0` and no shared L2 bridge or `proxy_arp`**.

## Security & Firewall Properties

1. **Provable elimination of sandbox-to-sandbox L2 attacks:** Because every sandbox terminates on an unbridged host veth interface, Ethernet broadcasts (`ff:ff:ff:ff:ff:ff`), subnet broadcasts, multicast, raw frames, and ARP probes emitted by sandbox A arrive only on host interface `st-A`. They are never bridged to sandbox B's `eth0`, and sandbox A cannot inject entries into any peer neighbor cache or shared FDB—even with full `CAP_NET_RAW` and `CAP_NET_ADMIN` inside its `netns`.
2. **MAC/IP/ARP anti-spoofing:** On host ingress (`table inet strata`, `prerouting` chain at explicit priority `-150` / `raw`), every packet entering from a host sandbox veth (`st-*`) MUST match its exact allocated source IPv4 (`ip saddr != <sbIP> drop`) and MAC (`ether saddr != <eth0MAC> drop`), non-IPv4 non-ARP packets (including IPv6) are dropped (`meta protocol != ip drop` / explicit ARP check or `disable_ipv6=1` + `ip6` drop), and `rp_filter=1` + permanent static neighbor (`nud permanent`, `arp_accept=0`) prevents ARP cache poisoning against the host.
3. **Host firewall coexistence & `nftables` hook interaction:** Eliminating bridging removes all reliance on `br_netfilter`. All routed traffic traverses standard Linux L3 netfilter hooks (`prerouting -> input/forward -> postrouting`) directly. `stratad` owns a single isolated **`table inet strata`** with explicit priorities:
   - `prerouting` (`priority -150`, policy `accept`): per-veth MAC/IP anti-spoof + per-sandbox new-connection rate/conntrack limits.
   - `input` (`priority -10`, policy `accept`): drop all traffic from `st-*` toward host addresses except the DNS forwarder (`ip daddr <gwIP> {tcp,udp} dport 53 accept`, rate-limited) and established/related return traffic.
   - `forward` (`priority -10`, policy `accept`): drop `st-* -> st-*` (sandbox-to-sandbox), drop RFC1918 / link-local (`169.254.0.0/16`) / loopback / CGNAT / multicast unless explicitly allow-listed in config, drop blocked egress TCP/UDP ports (default `25, 465, 587`), accept allow-listed and internet egress (`oifname != "st-*"`).
   - `postrouting` (`priority 100` / `srcnat`, policy `accept`): masquerade (`masquerade`) traffic from `ip saddr <net.cidr>` leaving non-sandbox interfaces (`oifname != "st-*"`).
   - `stratad` never flushes, modifies, or deletes foreign tables (`ufw`, `firewalld`, `docker`). (Note: host admins running default-drop foreign `FORWARD` chains must allow forwarding on `st-*`; Strata adds a `strata doctor` check and documents this.)
4. **Full /16 utilization:** Unnumbered `/32` peer addressing uses 1 IP per sandbox (65,533 usable sandboxes in `10.88.0.0/16`) rather than `/30` (which wastes 3 of 4 IPs per sandbox).
