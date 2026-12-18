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

The table gives the evidence kind, its weight *w*, and known failure cases.
Weights were tuned on the namespace test bench (section 7) and are kept
deliberately conservative: a single weak indicator never yields more than
~0.5.

### 5.1 Subnets

| Evidence | w | Notes / failure cases |
|---|---|---|
| `dhcp_mask`: DHCP OFFER/ACK option 1 + yiaddr | 0.80 | authoritative unless the DHCP server is misconfigured |
| `ra_prefix`: IPv6 RA prefix information option | 0.85 | |
| `ospf_mask`: OSPF hello network mask + source | 0.70 | |
| `rip_route`: RIPv2 route entry (remote subnet) | 0.45 | remote: no members observed |
| `arp_span`: smallest prefix covering ARP-seen IPs, rounded to ≥ /24 | 0.35 | wrong when a /16 is used sparsely or a /25 hosts only a few machines |
| `bcast_dst`: traffic to a directed broadcast address (x.y.z.255 …) | 0.40 | ambiguous for odd masks; checked against the candidate mask |

Hosts whose IP falls into a subnet get a `member_of` link.

### 5.2 Gateway

| Evidence | w | Notes |
|---|---|---|
| `dhcp_router`: DHCP option 3 | 0.70 | |
| `offlink_dst_mac`: share of frames to off-subnet IPv4 destinations addressed to this MAC (≥ 50 %) | 0.40–0.75 (scaled by share) | only the observer's own traffic is visible on a switched network |
| `offlink_src_mac`: frames from this MAC with off-subnet source IPs (≥ 3 distinct) | 0.40–0.75 | |
| `ra_router`: IPv6 RA with router lifetime > 0 | 0.70 | |
| `vrrp_master`: VRRP master for a virtual IP that DHCP announces as router | 0.50 | |

A gateway candidate whose MAC is not the one carrying off-subnet traffic
gets a 0.6 penalty (`gateway_mac_mismatch`).

### 5.3 DHCP and DNS servers

| Evidence | w | |
|---|---|---|
| `dhcp_offer` / `dhcp_ack` sent (option 54 server id) | 0.85 | relays: the relay address is reported, flagged |
| `dhcp_dns`: DHCP option 6 | 0.50 | |
| `dns_response`: UDP/53 responses sent | 0.70 | |
| `ra_rdnss`: RA RDNSS option | 0.50 | |

### 5.4 Names and services

| Evidence | w | |
|---|---|---|
| `dhcp_hostname`: DHCP option 12 / 81 | 0.60 | client-chosen, may be generic ("android-…") |
| `mdns_a`: mDNS A/AAAA answer | 0.70 | |
| `nbns_reg`: NetBIOS name registration / response | 0.60 | |
| `llmnr_resp`: LLMNR response | 0.55 | |
| `dns_ptr`: PTR answer for a local address | 0.50 | |
| `lldp_sysname` / `cdp_devid` | 0.80 | |
| `dnssd_srv`: DNS-SD SRV/PTR (service + port) | 0.70 | |
| `ssdp_notify`: SSDP NOTIFY / response (`NT`/`ST`, `SERVER`, `LOCATION`) | 0.60 | |
| `tcp_synack`: SYN-ACK observed from a port (passively seen listener) | 0.55 | needs to see the handshake |
| `nbns_server`: NetBIOS `<20>` name (file server) | 0.40 | |

### 5.5 VLANs and segments

| Evidence | w | |
|---|---|---|
| `dot1q_tag`: 802.1Q tagged frames for VLAN id | 0.90 | only visible on trunk/mirror ports |
| `cdp_native_vlan` / LLDP 802.1 PVID | 0.60 | |

Each VLAN (or the untagged domain) is one L2 `segment`.

### 5.6 Switches and unseen L2 devices

| Evidence | w | |
|---|---|---|
| `stp_bpdu`: BPDU whose bridge MAC is not otherwise an IP host | 0.75 | a Linux host bridge also emits BPDUs |
| `stp_root`: root bridge id different from sending bridge | 0.40 | implies another (unseen) bridge |
| `lldp_chassis` / `cdp_device` with bridge/switch capability | 0.85 | |

Unmanaged switches emit nothing and are therefore invisible; this is listed
in `LIMITATIONS.md`.

### 5.7 Routers

| Evidence | w | |
|---|---|---|
| `ospf_hello` | 0.85 | |
| `ospf_neighbor`: router id listed in someone else's hello | 0.40 | inferred, not seen |
| `rip_response` | 0.80 | |
| `vrrp_advert` | 0.80 | |
| gateway role (5.2) | inherited | |

### 5.8 Passive OS fingerprint (weak)

Inputs: initial TTL (observed TTL rounded up to 32/64/128/255), TCP window,
MSS, window scale, TCP option layout of SYN and SYN-ACK packets, plus the
DHCP parameter request list and vendor class. A small built-in signature table
(Linux, Windows, macOS/iOS, Android, BSD, embedded/busybox) gives a guess with
weight 0.15–0.35. Always shown as a hint; never used by other heuristics.

## 6. Exporters

### 6.1 containerlab

* one Linux bridge (`kind: bridge`) per L2 segment; the bridges are created
  by a generated `setup-bridges.sh` (containerlab requires host bridges to
  exist before deploy);
* one `alpine` node per host, with `exec` commands that run `udhcpc` (if
  the host was a DHCP client) or set its static address, and the observed
  hostname;
* one `frr` node per router/gateway, with `frr.conf` reproducing addresses,
  OSPF/RIP if observed, and NAT towards a stub "internet" node;
* one `dnsmasq` node (Alpine + dnsmasq) replaying DHCP (same range, mask,
  router, DNS, lease time, static leases for observed MAC/IP pairs) and DNS
  (observed local names as `address=` records);
* services announced by hosts are reproduced as listeners (`nc -lk`) so they
  are reachable, and documented when the real protocol cannot be emulated;
* `LIMITATIONS.md` lists everything below a confidence threshold, unseen
  devices, unknown services and what could not be reproduced.

### 6.2 GNS3

A `.gns3` project (JSON, revision 9) with generic `docker` and
`ethernet_switch` nodes and the same configs; positions are laid out on a
grid per segment.

## 7. Test plan

| Target | Content |
|---|---|
| `make check` | unit tests: every dissector on hand-built frames (hex bytes in the tests), truncation at every byte offset, JSON writer/reader round trip, YAML writer, redaction stability, confidence maths, inference on synthetic observation streams, pcapng writer read back by libpcap, seccomp sandbox (child process cannot `sendto`), and a symbol check that the binary does not import packet transmission functions |
| `make asan` | the same with `-fsanitize=address,undefined` |
| `make fuzz` | clang + libFuzzer, one target per dissector, a whole-frame target and a JSON-reader target; seed corpora from the unit-test frames |
| `make valgrind` | unit tests and an `infer` run under valgrind, `--error-exitcode` set |
| `make check-netns` | root only: the namespace test bench |

### 7.1 Namespace test bench (ground truth)

`tests/topologies/<name>/` contains `topo.sh` (builds namespaces, veth pairs,
bridges, NAT routers, dnsmasq, FRR, announcers), `traffic.sh` (realistic
traffic: DHCP, DNS, mDNS, NetBIOS, SSDP, HTTP, pings…) and `truth.json` (what
really exists). The runner (`tests/netns/run.sh`) builds the topology,
captures from a designated observer namespace (the "laptop"), runs the
traffic, stops, runs `infer`, then `nmscore` compares the model with
`truth.json`:

* precision and recall per entity type (subnet, gateway, dhcp_server,
  dns_server, host, hostname, service, vlan, switch, router);
* **confident errors**: predicted facts with confidence ≥ 0.8 that are false;
* mean confidence of true vs false positives (calibration);
* the interface TX counter of the observer before/after capture (must be
  unchanged).

Topologies, from easy to hard:

1. `home-basic` — one /24, an ISP box (NAT + dnsmasq DHCP/DNS), three hosts.
2. `home-services` — adds mDNS/DNS-SD, NetBIOS, LLMNR, SSDP and an IPv6 RA.
3. `office-stp` — STP-speaking switch between the gateway and hosts, LLDP/CDP
   announcer, a static-addressed server.
4. `routed-ospf` — two routers running OSPF and RIP on the observer's
   segment, a VRRP pair, a remote subnet.
5. `hard-vlan-dnat` — 802.1Q trunk with two VLANs (observer on the trunk), a
   silent switch, and a double NAT upstream.

The kernel used for development lacks the 8021q module, so VLAN tagging in
the bench is done by a tiny userspace tagging bridge (`tests/tools/vlanbr.c`,
AF_PACKET), which works with or without 8021q.

The bench scores are recorded in `bench/RESULTS.md` and summarised in the
README.
