/* Aggregated observations.
 *
 * The decoder feeds every successfully parsed message into these tables.
 * Nothing is stored per packet: each fact keeps a count and first/last
 * timestamps, so memory grows with the number of distinct facts. The
 * inference engine (infer.c) turns facts into weighted evidence. */
#ifndef NM_OBSERVE_H
#define NM_OBSERVE_H

#include <stddef.h>
#include <stdint.h>

#include "hmap.h"
#include "util.h"

struct seen {
	uint32_t count;
	double first, last;
};

void seen_hit(struct seen *s, double ts);
void seen_merge(struct seen *dst, const struct seen *src);

#define NM_MACREF 4
struct macref {
	uint8_t mac[6];
	uint32_t count;
};

/* Limits that keep memory bounded on hostile or huge captures. */
#define NM_MAX_IP4 65536
#define NM_MAX_IP6 16384
#define NM_MAX_STATIONS 16384
#define NM_MAX_FACTS 65536

struct ip4info {
	uint16_t vid;
	uint32_t ip;
	struct seen as_src, as_dst;
	struct macref src_mac[NM_MACREF], dst_mac[NM_MACREF];
	uint8_t ttl_max; /* highest TTL seen with this source */
	struct seen arp;   /* ARP sender */
	uint8_t arp_mac[6];
	int arp_macs;      /* distinct MACs claiming it via ARP (conflicts) */
	struct seen arp_target;
	struct seen bcast_dst; /* used as destination with broadcast MAC */
	struct seen gratuitous;
};

struct ip6info {
	uint16_t vid;
	uint8_t ip[16];
	struct seen as_src, as_dst;
	struct macref src_mac[NM_MACREF], dst_mac[NM_MACREF];
	uint8_t hlim_max;
	struct seen nd; /* NA / NS with link-layer option */
	uint8_t nd_mac[6];
};

#define NM_MAXVID 8

/* Passive TCP fingerprint of a SYN or SYN-ACK. */
struct fp_fact {
	uint16_t vid;
	int v6;
	uint32_t ip4;
	uint8_t ip6[16];
	uint8_t mac[6];
	int synack;
	uint8_t ttl;
	int df;
	uint16_t win, mss;
	int ws; /* -1 if absent */
	char optsig[64];
	struct seen s;
};

struct station {
	uint8_t mac[6];
	struct seen tx, rx;
	uint64_t tx_unicast, rx_unicast;
	uint64_t outgoing; /* frames marked outgoing by the capture (SLL) */
	uint64_t l2ctl_tx; /* frames sent to bridge-local groups (STP, LLDP, CDP) */
	uint64_t stp_tx;   /* of which STP BPDUs */
	int untagged;
	int nvid;
	uint16_t vid[NM_MAXVID];
	/* DHCP client side */
	struct seen dhcp_client;
	char dhcp_hostname[64];
	char dhcp_vendor[64];
	char dhcp_fqdn[128];
	int nprl;
	uint8_t prl[64];
	uint32_t dhcp_req_ip;
	uint32_t dhcp_lease_ip; /* yiaddr of an ACK addressed to this chaddr */
	struct seen dhcp_lease;
};

/* name / service facts */
enum name_src {
	NS_DHCP, NS_DHCP_FQDN, NS_MDNS, NS_NBNS, NS_LLMNR, NS_DNS_A, NS_DNS_PTR,
	NS_LLDP, NS_CDP, NS_COUNT
};
extern const char *const name_src_str[NS_COUNT];

struct name_fact {
	uint16_t vid;
	int has_mac, has_ip4, has_ip6;
	uint8_t mac[6];
	uint32_t ip4;
	uint8_t ip6[16];
	int src;
	char name[128];
	uint8_t nb_suffix;
	struct seen s;
};

enum svc_src { SS_DNSSD, SS_SSDP, SS_TCP, SS_NBNS, SS_COUNT };
extern const char *const svc_src_str[SS_COUNT];

struct svc_fact {
	uint16_t vid;
	uint8_t mac[6];
	int has_mac;
	uint32_t ip4;
	int src;
	char type[96];      /* "_smb._tcp", "urn:...:device:MediaRenderer:1", "tcp/22" */
	char instance[128];
	char target[128];
	char extra[192];    /* TXT / SERVER / LOCATION */
	uint16_t port;
	struct seen s;
};

struct dhcp_server {
	uint16_t vid;
	uint32_t ip;      /* IP source of the reply */
	uint32_t server_id;
	uint8_t mac[6];
	int relay;        /* giaddr was set */
	struct seen offer, ack, nak;
	int has_mask;
	uint32_t mask;
	int nrouters;
	uint32_t routers[4];
	int ndns;
	uint32_t dns[4];
	char domain[128];
	uint32_t lease;
	uint32_t pool_lo, pool_hi; /* range of yiaddr seen */
};

struct dhcp_lease {
	uint16_t vid;
	uint8_t chaddr[6];
	uint32_t ip;
	uint32_t server_ip;
	struct seen s;
};

struct dns_server {
	uint16_t vid;
	uint32_t ip;
	uint8_t mac[6];
	int v6;
	uint8_t ip6[16];
	struct seen responses;
	uint32_t authoritative;
	uint32_t clients; /* distinct clients (approx, capped) */
	uint32_t client_ip[8];
};

struct ssdp_fact {
	uint16_t vid;
	uint32_t ip;
	uint8_t mac[6];
	char server[128];
	char location[192];
	int ntypes;
	char types[8][128];
	struct seen s;
};

struct stp_fact {
	uint16_t vid;
	uint8_t src_mac[6];
	uint8_t bridge_mac[6];
	uint16_t bridge_prio;
	uint8_t root_mac[6];
	uint16_t root_prio;
	uint32_t root_cost;
	uint8_t version;
	int nports;
	uint16_t ports[8];
	struct seen s;
	struct seen tcn;
};

struct lldp_fact {
	uint16_t vid;
	uint8_t src_mac[6];
	int cdp;
	char chassis[130];
	char port[130];
	char sysname[128];
	char sysdesc[256];
	char platform[128];
	uint32_t caps; /* normalised: bit0 router, bit1 bridge/switch, bit2 AP, bit3 phone, bit4 station */
	int has_mgmt4;
	uint32_t mgmt4;
	int has_vlan;
	uint16_t native_vlan;
	struct seen s;
};

#define CAPN_ROUTER 1
#define CAPN_BRIDGE 2
#define CAPN_AP 4
#define CAPN_PHONE 8
#define CAPN_STATION 16

struct ospf_fact {
	uint16_t vid;
	uint32_t router_id;
	uint32_t src_ip;
	uint8_t src_mac[6];
	uint32_t area;
	uint32_t mask;
	uint16_t hello;
	uint32_t dead;
	uint32_t dr, bdr;
	uint8_t prio;
	int nnbr;
	uint32_t nbr[16];
	struct seen s;
};

struct rip_fact {
	uint16_t vid;
	uint32_t src_ip;
	uint8_t src_mac[6];
	uint8_t version;
	int nrte;
	struct {
		uint32_t addr, mask, nexthop, metric;
	} rte[32];
	struct seen s;
};

struct vrrp_fact {
	uint16_t vid;
	uint8_t vrid;
	uint32_t src_ip;
	uint8_t src_mac[6];
	uint8_t prio;
	uint8_t version;
	int nip;
	uint32_t vip[8];
	struct seen s;
};

struct ra_fact {
	uint16_t vid;
	uint8_t src_mac[6];
	uint8_t src_ip[16];
	uint16_t lifetime;
	uint8_t flags;
	uint32_t mtu;
	int npfx;
	struct {
		uint8_t prefix[16];
		uint8_t plen;
		uint8_t flags;
	} pfx[4];
	int nrdnss;
	uint8_t rdnss[4][16];
	struct seen s;
};

struct vlan_fact {
	uint16_t vid;
	struct seen s;
};

enum proto_id {
	P_ETH, P_ARP, P_IP4, P_IP6, P_ICMP6, P_UDP, P_TCP, P_DHCP, P_DNS, P_MDNS, P_LLMNR,
	P_NBNS, P_SSDP, P_STP, P_LLDP, P_CDP, P_OSPF, P_RIP, P_VRRP, P_COUNT
};
extern const char *const proto_str[P_COUNT];

struct obs {
	/* capture-level */
	uint64_t frames, bytes;
	double first_ts, last_ts;
	uint64_t decoded[P_COUNT], malformed[P_COUNT];
	int nlinktypes;
	int linktypes[8];
	int nfiles;
	char *files[16];
	uint64_t unicast_frames;
	uint64_t dropped_facts; /* facts not stored because a table was full */

	VEC(struct station) st;
	struct hmap st_idx;
	VEC(struct ip4info) ip4;
	struct hmap ip4_idx;
	VEC(struct ip6info) ip6;
	struct hmap ip6_idx;
	VEC(struct name_fact) names;
	VEC(struct svc_fact) svcs;
	VEC(struct dhcp_server) dhcps;
	VEC(struct dhcp_lease) leases;
	VEC(struct dns_server) dnss;
	VEC(struct ssdp_fact) ssdp;
	VEC(struct stp_fact) stp;
	VEC(struct lldp_fact) lldp;
	VEC(struct ospf_fact) ospf;
	VEC(struct rip_fact) rip;
	VEC(struct vrrp_fact) vrrp;
	VEC(struct ra_fact) ra;
	VEC(struct vlan_fact) vlans;
	VEC(struct fp_fact) fps;
	struct hmap fact_idx; /* generic index for the fact tables */
};

void obs_init(struct obs *o);
void obs_free(struct obs *o);

struct station *obs_station(struct obs *o, const uint8_t mac[6]);
struct station *obs_station_find(const struct obs *o, const uint8_t mac[6]);
struct ip4info *obs_ip4(struct obs *o, uint16_t vid, uint32_t ip);
struct ip4info *obs_ip4_find(const struct obs *o, uint16_t vid, uint32_t ip);
struct ip6info *obs_ip6(struct obs *o, uint16_t vid, const uint8_t ip[16]);
void macref_add(struct macref *r, const uint8_t mac[6]);
/* Returns the MAC with the highest count (NULL if none) and its share. */
const struct macref *macref_top(const struct macref *r, double *share);

/* Generic lookup-or-create for the fact vectors, keyed by a string that
 * starts with the table name. Sets ptr to NULL when the table is full. */
size_t obs_fact_lookup(struct obs *o, const char *key, size_t n_current, int *created);
#define FACT_GET(o, vec, key, ptr, cr)                                        \
	do {                                                                  \
		size_t _i = obs_fact_lookup((o), (key), (vec).n, &(cr));      \
		if (_i == SIZE_MAX) {                                         \
			(ptr) = NULL;                                         \
			break;                                                \
		}                                                             \
		if (cr)                                                       \
			VEC_PUSH_ZERO(vec);                                   \
		(ptr) = &(vec).v[_i];                                         \
	} while (0)

#endif
