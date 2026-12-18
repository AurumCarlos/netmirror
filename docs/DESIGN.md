# netmirror — design

netmirror listens passively to a local network, infers its topology and
services, and generates a containerlab (or GNS3) lab that reproduces it. This
document describes the architecture, file formats, inference heuristics and
test plan. It is kept up to date with the code; the per-heuristic sections
(weights, known failure cases) are the reference for what the tool claims.

## 1. Principles

1. **Passive by default, verifiably.** The capture path never transmits. This
   is enforced three ways: the code never calls `pcap_inject`/`pcap_sendpacket`;
   after the capture handle is open, a seccomp filter makes `socket`,
   `connect`, `sendto`, `sendmsg`, `sendmmsg` fail and kills the process on any
   `write`/`writev`/`pwrite64` to the capture descriptor; and the namespace
   test bench checks that the interface TX counter does not move during a
   capture.
2. **No claim without evidence.** Every entity, role, name, service and link
   in the model carries a confidence in [0, 1] and the list of timestamped
   evidence items that produced it. Guesses are labelled as guesses.
3. **Packets are hostile input.** All parsing goes through a bounds-checked
   reader (`struct rd`, `src/rd.h`): every read checks the remaining length and
   sets a sticky error flag instead of reading past the end. Every dissector is
   a libFuzzer target.
4. **Least privilege.** `capture` needs `CAP_NET_RAW` (+ `CAP_NET_ADMIN` for
   promiscuous mode). Once the handle is active the process drops to the
   invoking user (when started with sudo) or `nobody`, clears all
   capabilities, sets `PR_SET_NO_NEW_PRIVS`, and installs the seccomp filter.
   `infer`, `show` and `export` need no privileges at all.
5. **Privacy.** `--redact` on `show` and `export` replaces MAC addresses,
   free-text names and public IP addresses with stable pseudonyms. Anything
   committed to the repository is produced with `--redact` or comes from the
   synthetic test bench.
6. **Small and dependency-free.** C11, libpcap only. JSON (reader and writer)
   and YAML (writer) are implemented in the tree.

## 2. Command line

```
netmirror capture -i IFACE [-d SECONDS] [-c COUNT] [-f BPF] [-s SNAPLEN]
                  [--no-promisc] [-o FILE.pcapng]
netmirror infer   CAPTURE... [-o MODEL.json]
netmirror show    MODEL.json [--redact] [--min-confidence X] [--dot FILE|-]
netmirror export  MODEL.json --format containerlab|gns3 -o DIR [--redact]
                  [--name LAB] [--min-confidence X]
```

`infer` accepts any pcap or pcapng file readable by libpcap (link types
Ethernet, Linux cooked v1/v2 and raw IP).

## 3. Architecture

```
            +-----------+     +-------------+     +-----------+     +-----------+
 iface ---> |  capture  | --> | pcapng file | --> |  decode   | --> |  observe  |
            +-----------+     +-------------+     | (dissect) |     |  (stats)  |
                                                  +-----------+     +-----------+
                                                                          |
              +-----------+     +-----------+     +-----------+           v
   lab/ <---  | exporters | <-- | model.json| <-- |   infer   | <---------+
              +-----------+     +-----------+     +-----------+
```

| Layer      | Files                         | Responsibility |
|------------|-------------------------------|----------------|
| util       | `src/util.*`, `src/rd.h`, `src/strbuf.*` | allocation with checks, bounded reader, string builder |
| capture    | `src/capture.c`, `src/pcapng_w.c`, `src/privdrop.c` | live capture, pcapng writer, privilege drop + seccomp |
| input      | `src/pcapin.c`                | offline reading (via libpcap), link-type normalisation |
| dissectors | `src/dissect/*.c`             | one file per protocol, pure functions `bytes -> struct` |
| decode     | `src/decode.c`                | walks a frame through the dissectors, emits observations |
| observe    | `src/observe.c`               | aggregates observations per station / IP / protocol |
| infer      | `src/infer*.c`                | heuristics, confidence, entity graph |
| model      | `src/model.c`, `src/json.*`   | in-memory model, JSON (de)serialisation |
| output     | `src/show.c`, `src/redact.c`  | text summary, Graphviz, redaction |
| exporters  | `src/export_clab.c`, `src/export_gns3.c`, `src/yaml.*` | lab generation |

### 3.1 Dissectors

Each dissector has the shape

```c
int nm_<proto>_parse(const uint8_t *p, size_t len, struct nm_<proto> *out);
```

returning 0 on success and -1 on malformed input. Output structures have fixed
capacities (e.g. at most 32 DNS records, 255-byte names) and a `truncated`
flag; dissectors never allocate. Covered protocols:

| Protocol | Notes |
|----------|-------|
| Ethernet II / 802.3 + LLC/SNAP | EtherType or LLC dispatch |
| 802.1Q / 802.1ad | up to two stacked tags |
| ARP | Ethernet/IPv4 only |
| IPv4 | options skipped, fragments flagged (only first fragment decoded further) |
| IPv6 + NDP | extension headers walked (hop-by-hop, routing, dest-opts, fragment); ICMPv6 RS/RA/NS/NA with options (SLLA, TLLA, prefix, RDNSS, MTU) |
| UDP, TCP | headers only; TCP options parsed for fingerprinting |
| DHCPv4 | BOOTP header + options (1,3,6,12,15,50,51,53,54,55,57,60,61,81, …) |
| DNS | full message parser with compression-pointer loop protection; shared by DNS, mDNS, LLMNR |
| mDNS / DNS-SD | PTR/SRV/TXT/A/AAAA interpretation into names and services |
| LLMNR | DNS format on UDP 5355 |
| NetBIOS-NS | first-level name decoding, registrations, queries, responses |
| SSDP | HTTP-over-UDP header lines (NOTIFY, M-SEARCH, responses) |
| STP / RSTP | config and RST BPDUs (root/bridge id, cost, port) |
| LLDP | chassis id, port id, TTL, system name/description, mgmt address, capabilities |
| CDP | device id, addresses, port id, platform, capabilities, native VLAN |
| OSPFv2 hello | router id, area, mask, intervals, DR/BDR, neighbours |
| RIP v1/v2 | requests and responses, route entries |
| VRRP v2/v3 | VRID, priority, virtual addresses |

### 3.2 Decode and observation

`decode.c` turns one frame into a `struct nm_frame` (link addresses, VLAN
tags, L3/L4 summary) and calls the matching application dissector by port or
EtherType. Each successful parse is handed to `observe.c`, which keeps
aggregated tables (never per-packet storage):

* **stations** keyed by MAC + VLAN: frames sent/received, source IPv4/IPv6
  addresses with counts, number of distinct off-link source/destination IPs,
  TCP fingerprints, DHCP fingerprints, names, services;
* **ARP bindings**, **DHCP leases and offers**, **RA prefixes**,
  **DNS responders**, **BPDUs**, **LLDP/CDP neighbours**, **OSPF/RIP/VRRP**
  speakers, **broadcast destinations**.

Everything an observation contributes is recorded as an *evidence* item:
`kind`, human-readable `detail`, `weight`, `count`, `first_seen`,
`last_seen`. Identical evidence (same entity, kind, detail) is merged by
incrementing `count`, so memory is bounded by the number of distinct facts,
not by the capture length.

### 3.3 Confidence

For one claim with evidence items *e₁…eₙ* (distinct kinds/details):

```
eff(e)  = 1 - (1 - w(e)) ^ r(count(e)),   r(c) = min(3, 1 + 0.5·log2(c))
conf    = (1 - Π (1 - eff(eᵢ))) · Π penalty(j)       capped at 0.99
```

Repetition of the same evidence increases confidence with diminishing returns
(the same device repeating itself is not independent confirmation); distinct
evidence kinds combine as a noisy-OR. Contradicting evidence is applied as a
multiplicative `penalty` and is listed in the evidence with a negative
weight. Weights are per heuristic and documented in section 5.

## 4. Formats

### 4.1 Capture

`capture` writes **pcapng** (SHB, one IDB with `if_name` and
`if_tsresol = 9` (nanoseconds), EPBs, and a final ISB with the kernel drop
counters). The writer is in `src/pcapng_w.c` (libpcap 1.10 cannot write
pcapng).

### 4.2 Model

The model is a versioned JSON document (`"format": "netmirror-model"`,
`"version": 1`) fully specified in [`docs/MODEL.md`](MODEL.md). Entities:
`subnet`, `vlan`, `segment`, `host`, `switch`, `router`, `vrrp_group`.
Attributes that are themselves deductions (roles, names, services, OS
guesses) are *claims* with their own `confidence` and `evidence`. Links
(`member_of`, `in_vlan`, `routes`, `uplink`, …) are claims too.

### 4.3 Lab output

* containerlab: `topology.clab.yml`, `configs/<node>/…`, `LIMITATIONS.md`,
  `README.md`.
* GNS3: `<name>.gns3` (project JSON, format revision 9), `configs/…`,
  `LIMITATIONS.md`.

## 5. Inference heuristics

Each table gives the evidence `kind` (as written in the model), its weight
*w*, and known failure cases. The weights are the constants at the top of
`src/infer.c`; they were tuned on the namespace test bench (section 7) and
kept conservative: one weak indicator alone stays below 0.5, which is the
default display and export threshold.

### 5.1 Hosts and their addresses

| Evidence | w | Notes / failure cases |
|---|---|---|
| `l2_tx`: frames sent from this MAC | 0.90 | a MAC is not a device: a router with one MAC per port appears several times; randomised Wi-Fi MACs appear as new hosts |
| `l2_rx`: only ever a unicast destination | 0.40 | stale ARP caches keep departed hosts "alive" |
| `arp`: ARP sender address | 0.85 | proxy ARP binds foreign addresses to the router; penalty `arp_conflict` (0.7) when several MACs claim one address |
| `ip_src`: IPv4 source address, weighted by the share of its packets from this MAC | 0.70 × share | routed traffic carries remote addresses behind the router's MAC: only addresses inside a local subnet are bound, and VRRP virtual MACs are ignored (a VRRP master sends with its real address from the virtual MAC) |
| `dhcp_lease`: address acknowledged to this client MAC | 0.80 | |
| `ndp` / `ip6_src`: IPv6 neighbour discovery, IPv6 source | 0.80 / 0.60 × share | privacy addresses rotate |
| `referenced`: a host known only by an address (DNS server, OSPF neighbour, gateway announced by DHCP) | the role's confidence, else 0.30 | not seen speaking: location `remote` |

Not hosts: a MAC that only sent bridge control frames (STP, or LLDP/CDP
with bridge or access-point capability) and never received anything is a
switch port and is described by the switch entity instead.

Addressing (`addressing.method`): `dhcp_client` (0.70) when the MAC sent
DHCP client messages; otherwise `no_dhcp` (0.20, 0.35 after 10 minutes of
capture) as a weak guess of `static`. A lease renewed outside the capture
window makes a DHCP client look static.

The observer (`observer.host`) is recognised from frames the kernel marks
as outgoing (`outgoing`, 0.95; pcapng and Linux cooked captures), or else
from the share of unicast frames it is involved in (`unicast_share`,
0.3 + 0.6 × share). The same share says whether others' unicast was visible
(`visibility`: `switched` above 90 %, otherwise `mirrored`).

### 5.2 Subnets

| Evidence | w | Notes / failure cases |
|---|---|---|
| `dhcp_mask`: DHCP option 1 with the offered address | 0.80 | wrong only if the DHCP server is misconfigured |
| `ra_prefix`: IPv6 RA prefix information option | 0.85 | |
| `ospf_mask`: OSPF hello network mask and source | 0.70 | |
| `rip_route`: RIPv2 route entry | 0.45 | a remote subnet: no member is visible |
| `arp_span`: smallest prefix covering the ARP-seen addresses, at least a /24 | 0.35 (0.20 for a single address) | wrong for a sparsely used /16, or a /25 with few hosts |
| `bcast_dst`: traffic to the candidate's directed broadcast address | 0.40 | |

### 5.3 Gateway

| Evidence | w | Notes / failure cases |
|---|---|---|
| `dhcp_router`: DHCP option 3 | 0.70 | |
| `offlink_dst_mac`: share of frames to off-subnet IPv4 addresses sent to this MAC (≥ 50 %) | 0.40 + 0.35 × share | on a switched port only the observer's own traffic counts |
| `offlink_src_mac`: frames from ≥ 3 off-subnet addresses coming from this MAC (≥ 50 %) | 0.40 + 0.35 × share | a second router on the segment splits the share |
| `ra_router`: IPv6 RA with a non-zero router lifetime | 0.70 | |
| `vrrp_vip`: the address is a VRRP virtual address already seen as gateway | 0.50 | |

Penalty `gateway_mac_mismatch` (× 0.6): DHCP announces a router whose MAC is
not the one carrying ≥ 80 % of the off-subnet traffic. A gateway that never
broadcast and carried none of the observer's traffic is invisible (bench
topology 03: the firewall is missed).

### 5.4 DHCP and DNS servers

| Evidence | w | Notes / failure cases |
|---|---|---|
| `dhcp_offer` / `dhcp_ack` sent (option 54 server id) | 0.85 | relayed replies come from the relay: penalty `dhcp_relayed` (× 0.8) and `relayed: true` |
| `dhcp_dns`: DHCP option 6 | 0.50 | the announced server may be beyond the gateway: it becomes a `remote` host |
| `dns_response`: UDP/53 responses sent to local clients | 0.70 | |
| `ra_rdnss`: RA RDNSS option | 0.50 | |

### 5.5 Names and services

| Evidence | w | Notes / failure cases |
|---|---|---|
| `dhcp_hostname` / `dhcp_fqdn`: DHCP option 12 / 81 | 0.60 / 0.55 | chosen by the client, may be generic |
| `mdns_a`: mDNS A/AAAA answer | 0.70 | |
| `nbns_reg`: NetBIOS registration or answer | 0.60 | |
| `llmnr_resp`: LLMNR answer | 0.55 | |
| `dns_a` / `dns_ptr`: DNS answer for a local address | 0.45 / 0.50 | split-horizon DNS may name the address differently |
| `lldp_sysname` / `cdp_devid` | 0.80 | |
| `dnssd_srv`: DNS-SD SRV (service type, instance, port) | 0.70 | announced is not reachable: a stale record lingers |
| `ssdp_notify`: SSDP NOTIFY or search response | 0.60 | |
| `tcp_synack`: a SYN-ACK from a port (a listener seen passively) | 0.55 | needs the handshake to cross the observer; a SYN-ACK from an off-link address belongs to the remote host, not to the router that forwarded it |
| `nbns_server`: NetBIOS `<20>` name (file server) | 0.40 | |

Ports are named from a small table (`http`, `ipp`, `http-alt`, …); the
DNS-SD or SSDP type, when known, takes precedence.

### 5.6 VLANs and segments

| Evidence | w | Notes / failure cases |
|---|---|---|
| `dot1q_tag`: 802.1Q tagged frames for a VLAN id | 0.90 | only visible on a trunk or a mirror port; a NIC that strips tags hides them |
| `untagged_frames` | 0.95 | |

The LLDP port VLAN id (PVID) is decoded but not used yet.
Each VLAN, and the untagged domain, is one `segment`. A router with one MAC
on several VLANs is one host with addresses in each.

### 5.7 Switches and unseen L2 devices

| Evidence | w | Notes / failure cases |
|---|---|---|
| `stp_bpdu`: BPDU whose bridge MAC is not an IP host | 0.75 | a Linux host running a bridge also sends BPDUs (0.55 when the MAC is also a host) |
| `stp_root`: root bridge different from the sender | 0.40 | an `unseen` bridge: it exists, but nothing else is known |
| `stp_tcn`: topology change notification | 0.50 | |
| `lldp_chassis` / `cdp_device` with bridge or AP capability | 0.85 | |

Unmanaged switches send nothing and are invisible (bench topology 03,
`dumb-sw`); `LIMITATIONS.md` says so.

### 5.8 Routers and VRRP

| Evidence | w | Notes / failure cases |
|---|---|---|
| `ospf_hello` | 0.85 | |
| `ospf_neighbor`: router id listed in someone else's hello | 0.40 | a `router` entity, `seen: false` |
| `rip_response` | 0.80 | |
| `lldp_router_cap`: LLDP/CDP router capability | 0.60 | |
| `vrrp_advert` (group) / (member's router role) | 0.80 / 0.60 | the advertisement comes from the virtual MAC: it is credited to the owner of its source address; the most recent advertiser is the master, a silent backup is invisible |

### 5.9 Passive OS fingerprint (weak)

| Evidence | w | |
|---|---|---|
| `tcp_syn_fp` / `tcp_synack_fp`: initial TTL, window, MSS, option layout | 0.12–0.35 (× 0.7 for a SYN-ACK) | Linux, macOS/iOS, FreeBSD, Windows, network device, Unix-like |
| `dhcp_vendor`: DHCP option 60 (`MSFT`, `android-dhcp`, `udhcp`, `dhcpcd`) | 0.20–0.45 | |
| `ip_ttl`: highest TTL from the host (64 or 128 initial) | 0.10 / 0.15 | TTL 1 and 255 are protocol constants and ignored |

Shown as a hint with alternatives; never used by another heuristic, and not
reproduced by the exporters.

## 6. Exporters

Both exporters build the same plan (`src/export.c`) from the claims at or
above `--min-confidence` (default 0.5), then write it in their format.

* **Segments**: one Linux bridge per L2 segment (`nm<hash>-sN`, created by
  `setup-bridges.sh` before deploy; containerlab needs host bridges to
  exist). Observed switches are flattened into it.
* **Hosts**: an Alpine node with the observed MAC on `eth1`; `udhcpc`
  with the observed hostname for DHCP clients, otherwise the static address
  and default route.
* **Routers and gateways**: an FRR node with the addresses, OSPF (router id,
  area, timers) and RIP as observed, VRRP through `vrrpd` and a macvlan
  carrying the virtual MAC (the virtual address as /32, so that the parent
  interface keeps its connected route). Remote prefixes announced by a
  router are carried by a dummy interface (the loopback where the kernel has
  no dummy module).
* **DHCP and DNS**: a dnsmasq node per subnet whose DHCP server was seen,
  replaying the range, mask, router, lease time and leases, and answering for
  every reproduced host name. A server that was a plain host becomes that
  node; a server on a router gets a separate node at the highest free
  address. Nothing is forwarded: names outside the lab resolve to the
  Internet stub, and every query gets an answer (NODATA rather than REFUSED,
  which musl's resolver treats as fatal).
* **Internet**: a stub node behind the first gateway (198.18.0.0/30),
  holding the public addresses the LAN used and answering HTTP. The
  gateway's default route points to it (the management network's default
  route is removed on that router).
* **Services**: an HTTP responder with the node's name for web ports, an
  `nc` listener otherwise; announcements (mDNS, SSDP, NetBIOS) are not
  replayed.
* `LIMITATIONS.md` lists everything not reproduced, with confidences.

Each node's configuration is a plain `start.sh` (and `frr.conf`, `daemons`,
`dnsmasq.conf`) under `configs/<node>/`, readable without netmirror.

### 6.1 containerlab

`topology.clab.yml` (`kind: linux` nodes, `kind: bridge` segments) with the
configs bound into `/etc/netmirror` and an `exec: sh /etc/netmirror/start.sh`.
Images default to `alpine:3.20` and `frrouting/frr:v8.4.1` and can be
overridden with `NM_HOST_IMAGE`, `NM_FRR_IMAGE`, `NM_DHCP_IMAGE` (the
default DHCP image installs dnsmasq with `apk` at start).

### 6.2 GNS3

A `<name>.gns3` project (JSON, revision 9): an `ethernet_switch` per
segment and a `docker` node per lab node, the configuration embedded in the
node's start command (GNS3 has no bind mounts), deterministic UUIDs, nodes
laid out on a grid. `configs/` holds the same files for reading.

## 7. Test plan

| Target | Content |
|---|---|
| `make check` | unit tests (every dissector on hand-built frames, truncation at every offset, JSON/YAML, pcapng written then read by libpcap, seccomp and privilege drop, inference invariants, redaction, exporters), the symbol check (`tests/symcheck.sh`: no transmit or shell-out function imported), and the offline integration test (`tests/integration.sh`: synthetic capture → infer → show → export, error handling) |
| `make asan` | the same with `-fsanitize=address,undefined` |
| `make valgrind` | unit and integration tests under valgrind, every error and leak kind fatal |
| `make fuzz` | clang + libFuzzer: one target per dissector, a whole-frame target (decode + observe + infer) and a model target (JSON reader, show, redact, export); seeds from the unit-test frames; regressions kept in `fuzz/seeds/` |
| `make check-netns` | root: the namespace test bench (7.1) |
| `make check-labs` | root, docker, containerlab: deploys the labs exported from three bench topologies and checks them (7.2) |

### 7.1 Namespace test bench (ground truth)

`tests/topologies/<name>/` holds `topo.sh` (namespaces, veth pairs,
bridges, NAT routers, dnsmasq, FRR, announcers, and the traffic to
generate) and `truth.json` (what really exists; format in
`tests/topologies/README.md`). `tests/netns/run.sh` builds each topology,
captures with `netmirror capture` from the observer namespace, generates
traffic, tears down, runs `infer`, and `nmscore` compares the model with the
truth:

* precision, recall and F1 per entity type (subnet, vlan, host, address,
  name, role, service, switch, vrrp, router), counting a prediction at
  confidence ≥ 0.5;
* **confident errors**: false predictions at confidence ≥ 0.8;
* the observer's interface TX counter before and after the capture, which
  must not change (the passive guarantee, checked on every topology).

Topologies, from easy to hard:

1. `01-home-basic`: one /24, an ISP box (NAT, dnsmasq DHCP/DNS), DHCP
   clients and a static NAS.
2. `02-home-services`: adds mDNS/DNS-SD, NetBIOS, LLMNR, SSDP and listeners.
3. `03-office-stp`: STP switches (the root never seen directly), an LLDP
   access switch, a silent unmanaged switch, a gateway that never
   broadcasts.
4. `04-routed-ospf-vrrp`: two routers running OSPF and RIP, a VRRP group, a
   remote subnet; the observer on a mirror port.
5. `05-vlans-double-nat`: an 802.1Q trunk with two VLANs to the observer, a
   router on a stick with one MAC in both, and a second NAT upstream.

The development kernel lacks the 8021q module and VLAN filtering, so the
trunk is built by a small userspace tagging relay (`tests/tools/vlanbr.c`,
AF_PACKET), which works with or without 8021q.

### 7.2 Lab deployment checks

`tests/labs/run.sh` exports the bench models of topologies 01, 04 and 05
with `--format containerlab`, deploys them and checks: DHCP leases obtained
from the lab's dnsmasq (and logged by it), name resolution, the gateway,
OSPF adjacency and routes, the VRRP master, routing between VLANs, a page
fetched from the Internet stub, and a reproduced service.
