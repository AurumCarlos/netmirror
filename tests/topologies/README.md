# Test topologies

Each directory is a fake network built from Linux network namespaces, veth
cables and bridges, with real daemons (dnsmasq, avahi-daemon, FRR, busybox)
and a small generator (`tests/tools/nmgen`) for the protocols that have no
small daemon (LLDP, CDP, NetBIOS registrations, LLMNR, SSDP, VRRP).

Run them with `sudo make check-netns` (all) or
`sudo tests/netns/run.sh build/default 02-home-services` (one). Each run:

1. builds the network (`topo_up` in `topo.sh`);
2. records the observer interface's TX counter, starts `netmirror capture` on
   it (the observer namespace has no address and IPv6 disabled);
3. starts the traffic (`topo_traffic`): DHCP clients, browsing, announcements;
4. after the capture, checks that the TX counter has not moved (netmirror
   sent nothing) and tears everything down;
5. runs `netmirror infer`, `show`, `show --redact`, and scores the model
   against `truth.json` with `tests/tools/nmscore`.

Results go to `build/<variant>/netns/<topology>/` and the summary table to
`build/<variant>/netns/RESULTS.md`.

Tools needed: iproute2 (with `tc`), iptables, dnsmasq, busybox,
avahi-daemon and `dig` (topologies 02 and 05), FRR's zebra, ospfd and ripd
(topology 04). A topology whose tools are missing is skipped. FRR 8 to 10
work; on Ubuntu, the AppArmor profiles shipped for `ospfd` and `ripd` allow
a single instance with its files in `/run/frr` and must be unloaded for the
bench (`sudo apparmor_parser -R /etc/apparmor.d/ospfd`, same for `ripd`), as
the CI workflow does.

| Topology | What it exercises |
|---|---|
| `01-home-basic` | NAT home router with DHCP+DNS, DHCP clients, one static host; ordinary switch port |
| `02-home-services` | mDNS/DNS-SD, SSDP, NetBIOS, LLMNR, a Windows-like TTL; ordinary switch port |
| `03-office-stp` | STP root never seen directly, access switch with LLDP, silent unmanaged switch, DHCP server separate from the gateway |
| `04-routed-ospf-vrrp` | OSPF and RIPv2 routers, VRRP virtual gateway, remote subnet, public DNS; mirror (SPAN) port |
| `05-vlans-double-nat` | two tagged VLANs on a trunk, one router MAC on both, double NAT, IoT SSDP/mDNS |

## truth.json

What really exists in the network, written by hand from `topo.sh`. Its scope
is the LAN(s) the observer is attached to, plus remote things the network's
own configuration points at (a remote DNS server handed out by DHCP, a subnet
announced by a routing protocol). The Internet stand-in is out of scope.
Entities that a passive observer cannot possibly detect (an unmanaged switch)
are still listed: missing them lowers recall, which is the honest result.

```json
{
  "topology": "name",
  "min_f1": 0.75,                       // the bench fails below this
  "subnets": [ { "cidr": "10.0.0.0/24", "vlan": null, "location": "local|remote" } ],
  "vlans": [ 10, 20 ],
  "hosts": [ {
      "mac": "02:00:00:01:00:01",
      "virtual": false,                 // true for a VRRP virtual MAC
      "addresses": [ "10.0.0.1" ],
      "names": [ "laptop" ],            // compared without domain, case-insensitive
      "roles": [ { "role": "gateway", "subnet": "10.0.0.0/24" }, { "role": "dhcp_server" } ],
      "services": [ { "proto": "tcp", "port": 445 }, { "name": "upnp:MediaRenderer" } ]
  } ],
  "remote_hosts": [ { "address": "198.51.100.53", "roles": [ { "role": "dns_server" } ] } ],
  "switches": [ { "name": "core-sw", "mac": "02:..", "bridge_id": "4096/02:.." } ],
  "vrrp_groups": [ { "vrid": 30, "virtual_addresses": [ "10.30.1.1" ] } ],
  "routers": [ { "router_id": "3.3.3.3" } ]   // routers known only from OSPF neighbor lists
}
```

## Scoring

`nmscore` turns the model and the truth into sets of keys per entity type
(subnet, vlan, host, address, name, role, service, switch, vrrp, router) and
counts true positives, false positives and misses. A model claim counts as a
prediction when its confidence is at least 0.5. A **confident error** is a
false positive with confidence 0.8 or more: the tool asserted something wrong
while sounding sure, which is the failure that matters most.

A service is keyed by protocol and port when the model has a port, by name
otherwise. A switch matches a truth switch by bridge ID, MAC or name; the
same device described by STP and LLDP counts once. Remote hosts without a
role are not scored (they are just the far ends of traffic).
