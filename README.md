# netmirror

[![CI](https://github.com/AurumCarlos/netmirror/actions/workflows/ci.yml/badge.svg)](https://github.com/AurumCarlos/netmirror/actions/workflows/ci.yml)

Listen to a LAN without sending a single packet, work out what is on it,
and generate a [containerlab](https://containerlab.dev) or GNS3 lab that
reproduces it.

![demo: a fake home network built in namespaces, captured, inferred, shown and exported](demo/demo.gif)

> **Use netmirror only on a network that you own or that you are
> authorised to analyse.** Passive listening is still interception: the
> capture files and the model hold addresses, names and traffic metadata of
> the people on that network.

## The problem

You want a lab that looks like a real network (your home, a small office,
a customer site) to test a change, train, or reproduce a bug. Drawing it by
hand means guessing what is there. Scanning it is intrusive, noisy, and
often not allowed.

netmirror only listens. From the broadcast and multicast chatter every LAN
produces (DHCP, ARP, mDNS, NetBIOS, LLMNR, SSDP, STP, LLDP/CDP, OSPF, RIP,
VRRP, IPv6 router advertisements…) and from whatever unicast reaches the
observer, it infers subnets, gateways, DHCP and DNS servers, hosts, names,
services, VLANs, switches and routers. **Every deduction carries a
confidence score and the list of evidence that supports it**, and what is
only a guess is labelled as one. Then it writes a lab: Linux bridges for
the L2 segments, Alpine containers for the hosts, FRR for the routers, a
dnsmasq node that replays the DHCP and DNS service, and a `LIMITATIONS.md`
that says what was not reproduced.

```
netmirror capture -i wlan0 -d 600 -o home.pcapng
netmirror infer home.pcapng -o home.model.json
netmirror show home.model.json --redact          # --dot for Graphviz
netmirror export home.model.json --format containerlab -o lab/
netmirror export home.model.json --format gns3 -o lab-gns3/
```

## What it looks like

`show --redact` on a bench network with two OSPF routers, a VRRP group and
an observer on a mirror port (MACs, names and public addresses are
pseudonyms):

```
Capture: 1080 packets over 44 s, observer 02:ab:de:af:78:c1 10.30.1.10 (mirrored port)

Subnet 10.30.1.0/24  (evidence: OSPF hello mask, ARP)                         0.99
  gateway   10.30.1.2       02:d3:f7:2d:29:ab (89% off-subnet traffic)        0.98
  router    10.30.1.2       (OSPF, VRRP)                                      0.99
  gateway   10.30.1.1       00:00:5e:00:01:1e (91% off-subnet traffic, VRRP VIP)  0.99
  dns       198.51.100.171  (remote)          (DNS responses)                 0.97
  router    10.30.1.3       02:a1:0b:c0:f6:54 (OSPF, RIP)                     0.99
  host      10.30.1.10      02:ab:de:af:78:c1 services: http-alt (TCP) [Linux?]  0.99
  host      10.30.1.11      02:54:d5:4f:5a:a0 [Linux?]                        0.99

Remote Subnet 10.30.2.0/24  (evidence: RIP route)                             0.83
```

The right column is the confidence. Each line names its strongest
evidence; the model (`--json`, specified in [docs/MODEL.md](docs/MODEL.md))
has all of it, for example:

```json
{ "kind": "offlink_src_mac",
  "detail": "89% of frames from 3 off-subnet addresses come from this MAC",
  "weight": 0.71, "count": 287,
  "first_seen": "2026-12-18T13:22:20.384Z", "last_seen": "2026-12-18T13:22:59.462Z" }
```

## Install

Dependencies: a C11 compiler, GNU make and **libpcap** (nothing else).

```sh
# Arch Linux
sudo pacman -S --needed base-devel libpcap
# Debian / Ubuntu
sudo apt install build-essential libpcap-dev

make
sudo make install            # PREFIX=/usr/local by default, installs the man page
```

### Capturing without root

`capture` needs to open a raw socket and, for promiscuous mode, to change
the interface flags. Give the binary exactly those two capabilities instead
of running it as root:

```sh
sudo setcap cap_net_raw,cap_net_admin+ep /usr/local/bin/netmirror
netmirror capture -i wlan0 -d 600 -o home.pcapng
```

As soon as the interface is open, netmirror drops every privilege (and, if
started through `sudo`, switches back to your user). `infer`, `show` and
`export` never need privileges.

## Passive by design

The default mode sends nothing, ever, and this is enforced rather than
promised:

* the capture handle is never used to transmit (no `pcap_inject`, no
  `pcap_sendpacket`);
* after the interface is open, a seccomp filter makes `socket`, `connect`,
  `sendto`, `sendmsg` and friends fail, and kills the process if it writes
  to the capture descriptor;
* `make check` verifies that the binary does not even import a transmit
  function (`pcap_inject`, `pcap_sendpacket`, `sendto`, `send`, …);
* the namespace bench reads the observer interface's TX counter before and
  after every capture and fails if it moved (it never has).

There is no active mode and no port scan. If one is ever added, it will
only confirm a hypothesis (a targeted ARP or ping), print a clear warning,
and never be the default.

## Sharing results: `--redact`

`show --redact` and `export --redact` replace MAC addresses, host names and
public IP addresses with pseudonyms that are stable within a model
(SipHash keyed by a random salt stored in the model), so the structure is
kept while the identities are not. Everything in this repository (README,
examples, tests, the demo) is redacted or synthetic; no real capture is
committed. Keep your unredacted captures and models private.

## How well does it work?

A ground-truth bench (`make check-netns`, root) builds five networks in
Linux network namespaces, from a basic home network to an 802.1Q trunk with
two VLANs behind a double NAT, generates realistic traffic, captures it
from an observer with `netmirror capture`, infers a model and scores it
against a `truth.json` written by hand. A prediction counts when its
confidence is at least 0.5; a *confident error* is a false prediction at
0.8 or more. Latest run (45 s captures, [bench/RESULTS.md](bench/RESULTS.md)):

| Topology | Precision | Recall | F1 | Confident errors |
|---|---:|---:|---:|---:|
| 01-home-basic | 1.00 | 0.94 | 0.97 | 0 |
| 02-home-services | 1.00 | 1.00 | 1.00 | 0 |
| 03-office-stp | 1.00 | 0.88 | 0.94 | 0 |
| 04-routed-ospf-vrrp | 1.00 | 1.00 | 1.00 | 0 |
| 05-vlans-double-nat | 1.00 | 1.00 | 1.00 | 0 |
| **All** | **1.00** | **0.96** | **0.98** | **0** |

| Entity type | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| subnet | 7 | 0 | 0 | 1.00 | 1.00 |
| vlan | 2 | 0 | 0 | 1.00 | 1.00 |
| host | 27 | 0 | 1 | 1.00 | 0.96 |
| address | 29 | 0 | 1 | 1.00 | 0.97 |
| name | 16 | 0 | 0 | 1.00 | 1.00 |
| role (gateway, router, DHCP, DNS) | 18 | 0 | 0 | 1.00 | 1.00 |
| service | 8 | 0 | 1 | 1.00 | 0.89 |
| switch | 2 | 0 | 1 | 1.00 | 0.67 |
| vrrp | 1 | 0 | 0 | 1.00 | 1.00 |

What was missed, and why: a NAS web server that no one visited during the
capture (01), a firewall that never broadcast anything and carried none of
the observer's traffic (03), and an unmanaged switch, which by nature says
nothing (03).

Read these numbers with care: the bench networks are small, clean and
written by the same people who tuned the heuristics. A real network is
noisier (randomised Wi-Fi MACs, sleeping devices, captures that miss the
DHCP exchange). The bench is there to catch regressions and confident
errors, not to promise accuracy at home.

The exported labs are tested too: `make check-labs` (root, docker,
containerlab) deploys the labs generated from three bench models and checks
that hosts get their DHCP lease from the lab's dnsmasq, resolve names,
reach their gateway, that OSPF forms an adjacency and VRRP elects a master,
that VLANs route to each other and that the Internet stub answers (48
checks, all passing).

## Limits

* **Visibility.** On a switched port the observer sees broadcast,
  multicast and its own traffic only. Unicast between other hosts (a
  service nobody used while it listened, a silent server) is invisible.
  A mirror port or a hub shows much more; `show` says which case applies.
* **Silence.** Devices that send nothing during the capture do not exist
  for netmirror. Unmanaged switches never appear, except as an inferred
  "unseen" STP bridge when one is mentioned by others.
* **Time.** Leases are often renewed outside a short capture; a DHCP client
  can then look static. Longer captures (10 minutes or more) help.
* **Guesses.** Operating systems are weak hints from TTLs, TCP options and
  DHCP fingerprints. "Static addressing" is a guess from the absence of
  DHCP.
* **The lab is a sketch.** Hosts are Alpine containers with placeholder
  listeners, not the real applications; announcements (mDNS, SSDP, NetBIOS)
  are not replayed; NAT is replaced by routing to a single "internet" stub;
  Wi-Fi, link speeds, firewalls and anything not deduced with enough
  confidence are left out. Each lab's `LIMITATIONS.md` lists what applies.
* IPv4 is fully supported; IPv6 is decoded (RA, NDP, addresses) but not
  reproduced in the labs.

## Development

| Command | What it runs |
|---|---|
| `make` | builds `build/default/netmirror` (`-Wall -Wextra -Werror -std=c11 -g`) |
| `make check` | unit tests (dissectors on hand-built frames, truncation at every offset, inference, redaction, exporters, seccomp), the passive-symbol check and an offline end-to-end test |
| `make asan` | the same under `-fsanitize=address,undefined` |
| `make valgrind` | the same under valgrind, any error or leak fatal |
| `make fuzz` | one libFuzzer target per dissector, plus whole-frame and model targets (`FUZZ_SECONDS=60` each) |
| `sudo make check-netns` | the ground-truth bench above |
| `sudo make check-labs` | deploys and checks exported labs (after `check-netns`) |

Every parser treats packets as hostile: lengths are checked before every
read through a bounds-checked reader, and the fuzzers run in CI.

* [docs/DESIGN.md](docs/DESIGN.md): architecture, every heuristic with its
  weight and failure cases, exporters, test plan.
* [docs/MODEL.md](docs/MODEL.md): the model format.
* [tests/topologies/README.md](tests/topologies/README.md): the bench and
  its ground truth.
* `demo/demo.sh` (root): the demo above, on a namespace network.

## License

MIT, see [LICENSE](LICENSE).
