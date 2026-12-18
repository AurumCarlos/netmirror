# The netmirror model (format version 1)

`netmirror infer` writes a model: one JSON document describing what was
deduced from a capture. `show` and `export` read it; nothing else is needed
to rebuild a lab. This page specifies the format. The examples are taken
from the namespace test bench and were passed through `--redact`.

The model never states a fact without saying why: every deduction carries a
`confidence` in [0, 0.99] and the list of `evidence` items behind it.

## Versioning

* `"format": "netmirror-model"` identifies the document.
* `"version"` is an integer, currently `1`. It changes when a member
  changes meaning or a required member is added or removed.
* Readers refuse a document whose `version` is greater than the one they
  know, and ignore members they do not know. Writers may add optional
  members without changing `version`.

## Top level

```json
{
  "format": "netmirror-model",
  "version": 1,
  "generator": "netmirror 0.1.0",
  "redaction_salt": "<32 hex digits>",
  "capture": { ... },
  "observer": { ... },
  "entities": [ ... ],
  "links": [ ... ],
  "notes": [ "..." ],
  "redacted": true
}
```

| Member | Type | Meaning |
|---|---|---|
| `generator` | string | program and version that wrote the model |
| `redaction_salt` | string | random key for `--redact` (SipHash-2-4). Removed from redacted output, so a redacted model cannot be redacted again with the same pseudonyms. **Keep the unredacted model private.** |
| `capture` | object | what was read (below) |
| `observer` | object or null | the capturing host and what it could see |
| `entities` | array | subnets, segments, VLANs, hosts, switches, routers, VRRP groups |
| `links` | array | relations between entities |
| `notes` | array of strings | general caveats (e.g. "only broadcast and the observer's own traffic were visible") |
| `redacted` | bool | present and true when the document went through `--redact` |

### `capture`

| Member | Type | Meaning |
|---|---|---|
| `files` | array of strings | input files (basenames; `capture-N` when redacted) |
| `packets`, `bytes` | number | frames read |
| `start`, `end` | string | ISO 8601 UTC timestamps of the first and last frame |
| `duration_s` | number | `end - start` in seconds |
| `linktypes` | array of numbers | pcap link types seen (1 = Ethernet, 113/276 = Linux cooked) |
| `decoded` | object | frames successfully decoded, per protocol |
| `malformed` | object | frames rejected by a dissector, per protocol |
| `facts_dropped` | number | observations discarded because a table was full (bounded memory) |

### `observer`

| Member | Type | Meaning |
|---|---|---|
| `host` | string | id of the host entity that captured |
| `confidence`, `evidence` | | how it was recognised (`outgoing` frames marked by the kernel, or `unicast_share`) |
| `visibility` | string | `switched` (broadcast plus own unicast), `mirrored` (others' unicast seen too) or `unknown` |

## Claims and evidence

Everything deduced is a *claim*: an object with at least

```json
{ "confidence": 0.97, "evidence": [ { ... }, ... ] }
```

An evidence item:

| Member | Type | Meaning |
|---|---|---|
| `kind` | string | the indicator, as listed in [DESIGN.md](DESIGN.md) section 5 |
| `detail` | string | human-readable specifics ("DHCP option 3 192.168.1.1 from server 192.168.1.1") |
| `weight` | number | the indicator's weight; negative for a penalty (contradicting evidence) |
| `count` | number | how many times this exact item was observed |
| `first_seen`, `last_seen` | string | ISO 8601 UTC, absent when not tied to frames |

Confidence combines the items as described in DESIGN.md section 3.3. A
claim with an empty `evidence` array is derived from other claims (a link,
for example, takes the confidence of the claim it summarises).

## Entities

Every entity has `id` (unique string), `type`, `confidence` and `evidence`.
Identifiers are stable for a given network: they are built from MAC
addresses, prefixes or protocol identifiers, never from counters.

### `subnet`

```json
{
  "id": "subnet:10.30.1.0/24", "type": "subnet",
  "confidence": 0.99, "evidence": [ { "kind": "ospf_mask", ... } ],
  "cidr": "10.30.1.0/24", "family": "ipv4", "vlan": null,
  "location": "local", "segment": "segment:untagged",
  "gateway": "host:00:00:5e:00:01:1e"
}
```

| Member | Meaning |
|---|---|
| `cidr`, `family` | prefix and `ipv4`/`ipv6` |
| `vlan` | VLAN id, or null when untagged |
| `location` | `local` (members seen on the capture link) or `remote` (only announced, e.g. by RIP) |
| `segment` | id of the L2 segment it lives on, null when remote |
| `gateway` | id of the most likely gateway host, or null |

### `segment` and `vlan`

A segment is one L2 broadcast domain as seen by the observer:
`segment:untagged`, or `segment:vlanN` for each 802.1Q VLAN seen on a
trunk. Members: `vlan` (number or null). A `vlan` entity (`vlan:N`) has
`vid`; the segment is linked to it by `in_vlan`.

### `host`

```json
{
  "id": "host:02:d3:ed:cb:df:83", "type": "host",
  "confidence": 0.99, "evidence": [ { "kind": "l2_tx", ... } ],
  "mac": "02:d3:ed:cb:df:83", "location": "local", "virtual": false,
  "vlans": [ null ],
  "addresses": [ ... ], "names": [ ... ], "roles": [ ... ],
  "services": [ ... ], "addressing": { ... }, "os": { ... }
}
```

| Member | Meaning |
|---|---|
| `id` | `host:<mac>` for hosts seen at L2; `host:ip:<address>` (with `@vlanN` when needed) for hosts known only by address (beyond a router, or a DNS server that never spoke on the link) |
| `mac` | null for `host:ip:` hosts |
| `location` | `local` or `remote` |
| `virtual` | true for VRRP virtual MACs (`00:00:5e:00:01:xx`): a shared address, not a device |
| `vlans` | VLANs the host was seen in (null = untagged) |
| `addresses[]` | claims: `address`, `family`, `subnet` (id or null) |
| `names[]` | claims: `name`, `sources` (`dhcp`, `dhcp-fqdn`, `mdns`, `netbios`, `llmnr`, `dns`, `dns-ptr`, `lldp`, `cdp`) |
| `roles[]` | claims: `role` (`gateway`, `router`, `dhcp_server`, `dns_server`), `subnet` (id or null), optional `config` |
| `services[]` | claims: `name`, `proto`, `port` (null when unknown), optional `instance`, `upnp_type`, `info` |
| `addressing` | claim or null: `method` is `dhcp` or `static` (static is a weak guess: absence of DHCP) |
| `os` | claim or null: `guess`, plus `alternatives` (`guess`, `confidence`); weak by design |

Role `config` objects carry what the exporters need:

* `dhcp_server`: `netmask`, `routers`, `dns_servers`, `domain`,
  `lease_time`, `addresses_seen_low`, `addresses_seen_high`, `relayed`,
  `leases` (`mac`, `address`).
* `router`: `router_id`; `ospf` (`area`, `netmask`, `hello_interval`,
  `dead_interval`, `priority`); `rip` (`version`, `routes`: `prefix`,
  `metric`).

A host may also carry `dhcp_fingerprint` (`parameter_request_list`,
`vendor_class`), used for the OS guess.

### `switch`

```json
{
  "id": "switch:stp:02:f5:e0:57:7d:4f", "type": "switch",
  "confidence": 0.99, "evidence": [ { "kind": "lldp_chassis", ... } ],
  "seen": true, "kind": "switch", "name": "name-4828",
  "description": "name-48d5", "platform": null,
  "bridge_id": "32768/02:f5:e0:57:7d:4f", "mac": "02:f5:e0:57:7d:4f",
  "management_address": "10.20.0.3", "same_device_as": null
}
```

`seen` is false for a bridge known only indirectly (an STP root that never
sent a frame the observer could see). `kind` is `switch` or `access_point`.
`same_device_as` names another switch entity when STP and LLDP/CDP describe
the same box.

### `router`

Routers known only from others' announcements (an OSPF neighbour listed in
a hello): `seen` (false), `router_id`, `protocols`, `ospf_area`. Routers
that spoke on the link are hosts with a `router` role instead.

### `vrrp_group`

`vrid`, `vlan`, `virtual_addresses`, and `members` (`host`, `address`,
`priority`, `last_advert`, `state`). Only routers that advertised are
known: a silent backup is invisible.

## Links

```json
{ "from": "host:02:d3:ed:cb:df:83", "to": "subnet:10.30.1.0/24",
  "kind": "gateway_of", "confidence": 0.97, "evidence": [ ... ] }
```

| `kind` | from → to |
|---|---|
| `attached_to` | host → segment |
| `member_of` | host → subnet |
| `gateway_of` | host → subnet |
| `in_vlan` | segment → vlan |
| `bridges` | switch → segment |
| `same_device` | switch → switch |

## Redaction

`show --redact` and `export --redact` replace, with pseudonyms that are
stable for a given model:

* MAC addresses by locally administered ones (`02:…`), except VRRP virtual
  MACs, which are protocol constants;
* host, switch and domain names by `name-xxxx`;
* public IPv4 addresses by addresses from the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24);
* IPv6 unicast prefixes by prefixes inside 2001:db8::/32, and every IPv6
  interface identifier (which often embeds the MAC) by a hash; link-local
  addresses keep `fe80::/64`;
* the same values when they appear inside identifiers and `detail` strings.

Private IPv4 addresses and multicast addresses are kept: they describe the
structure, not the owner. The capture file names are replaced and
`redaction_salt` is dropped.
