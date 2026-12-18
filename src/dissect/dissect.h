/* Protocol dissectors.
 *
 * Every dissector is a pure function `bytes -> struct`. It returns 0 on
 * success and -1 on malformed or unsupported input, never reads outside
 * [p, p + len) (all reads go through struct rd), and never allocates.
 * Output structures have fixed capacities; when the input holds more items
 * than fit, the extra items are dropped and `truncated` is set. Text fields
 * are NUL-terminated and contain no control characters. */
#ifndef NM_DISSECT_H
#define NM_DISSECT_H

#include <stddef.h>
#include <stdint.h>

/* ---- Ethernet / 802.1Q / LLC ------------------------------------------ */

#define ETH_P_IPV4 0x0800
#define ETH_P_ARP 0x0806
#define ETH_P_IPV6 0x86dd
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88a8
#define ETH_P_QINQ_OLD 0x9100
#define ETH_P_LLDP 0x88cc

struct nm_dot1q {
	uint16_t tpid; /* 0x8100 or 0x88a8 */
	uint8_t pcp;
	uint8_t dei;
	uint16_t vid;
	uint16_t inner_type; /* EtherType that follows the tag */
};

int nm_dot1q_parse(const uint8_t *p, size_t len, uint16_t tpid, struct nm_dot1q *out);

#define NM_ETH_MAXTAGS 2
struct nm_eth {
	uint8_t dst[6];
	uint8_t src[6];
	int ntags;
	struct nm_dot1q tag[NM_ETH_MAXTAGS];
	uint16_t ethertype; /* final EtherType, or 0 for 802.3/LLC frames */
	int llc;            /* 802.3 frame with LLC header */
	uint8_t dsap, ssap, ctrl;
	int snap;
	uint32_t snap_oui;
	uint16_t snap_pid;
	size_t payload_off; /* offset of the L3 payload in the frame */
	size_t payload_len;
};

int nm_eth_parse(const uint8_t *p, size_t len, struct nm_eth *out);

/* ---- ARP ---------------------------------------------------------------- */

struct nm_arp {
	uint16_t op; /* 1 request, 2 reply */
	uint8_t sha[6];
	uint32_t spa; /* host byte order */
	uint8_t tha[6];
	uint32_t tpa;
};

int nm_arp_parse(const uint8_t *p, size_t len, struct nm_arp *out);

/* ---- IPv4 --------------------------------------------------------------- */

struct nm_ip4 {
	uint8_t ihl; /* bytes */
	uint8_t tos;
	uint16_t total_len;
	uint16_t id;
	int df, mf;
	uint16_t frag_offset; /* in 8-byte units */
	uint8_t ttl;
	uint8_t proto;
	uint32_t src, dst; /* host byte order */
	size_t payload_off;
	size_t payload_len;
	int truncated; /* capture shorter than total_len */
};

int nm_ip4_parse(const uint8_t *p, size_t len, struct nm_ip4 *out);

/* ---- IPv6 --------------------------------------------------------------- */

struct nm_ip6 {
	uint8_t tclass;
	uint32_t flow;
	uint16_t plen;
	uint8_t hlim;
	uint8_t src[16], dst[16];
	uint8_t proto; /* upper-layer protocol after extension headers */
	int fragment;  /* a non-first fragment (payload not decodable) */
	size_t payload_off;
	size_t payload_len;
	int truncated;
};

int nm_ip6_parse(const uint8_t *p, size_t len, struct nm_ip6 *out);

/* ---- ICMPv6 / NDP ------------------------------------------------------- */

#define ICMP6_RS 133
#define ICMP6_RA 134
#define ICMP6_NS 135
#define ICMP6_NA 136

#define NM_NDP_MAXPFX 4
#define NM_NDP_MAXRDNSS 4
struct nm_ndp_prefix {
	uint8_t plen;
	uint8_t flags; /* L=0x80, A=0x40 */
	uint32_t valid, preferred;
	uint8_t prefix[16];
};

struct nm_icmp6 {
	uint8_t type, code;
	/* RA */
	uint8_t cur_hlim;
	uint8_t ra_flags; /* M=0x80, O=0x40 */
	uint16_t router_lifetime;
	uint32_t reachable, retrans;
	/* NS / NA */
	uint8_t target[16];
	uint32_t na_flags; /* R=0x80000000, S=0x40000000, O=0x20000000 */
	/* options */
	int has_slla, has_tlla;
	uint8_t slla[6], tlla[6];
	uint32_t mtu;
	int nprefix;
	struct nm_ndp_prefix prefix[NM_NDP_MAXPFX];
	int nrdnss;
	uint8_t rdnss[NM_NDP_MAXRDNSS][16];
	uint32_t rdnss_lifetime;
	int truncated;
};

int nm_icmp6_parse(const uint8_t *p, size_t len, struct nm_icmp6 *out);

/* ---- UDP / TCP ---------------------------------------------------------- */

struct nm_udp {
	uint16_t sport, dport;
	uint16_t length;
	size_t payload_off;
	size_t payload_len;
};

int nm_udp_parse(const uint8_t *p, size_t len, struct nm_udp *out);

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_ECE 0x40
#define TCP_CWR 0x80

struct nm_tcp {
	uint16_t sport, dport;
	uint32_t seq, ack;
	uint8_t doff; /* header length in bytes */
	uint8_t flags;
	uint16_t window;
	int has_mss, has_ws, has_ts, sack_ok;
	uint16_t mss;
	uint8_t wscale;
	uint32_t tsval;
	/* option layout signature, p0f style: M=MSS N=NOP W=wscale S=SACKOK
	 * T=timestamp E=EOL ?n=unknown kind n, e.g. "M,N,W,N,N,T,S,E" */
	char optsig[64];
	size_t payload_off;
	size_t payload_len;
};

int nm_tcp_parse(const uint8_t *p, size_t len, struct nm_tcp *out);

/* ---- DHCPv4 ------------------------------------------------------------- */

#define DHCP_DISCOVER 1
#define DHCP_OFFER 2
#define DHCP_REQUEST 3
#define DHCP_DECLINE 4
#define DHCP_ACK 5
#define DHCP_NAK 6
#define DHCP_RELEASE 7
#define DHCP_INFORM 8

#define NM_DHCP_MAXADDR 4
struct nm_dhcp {
	uint8_t op, htype, hlen, hops;
	uint32_t xid;
	uint16_t secs, flags;
	uint32_t ciaddr, yiaddr, siaddr, giaddr; /* host byte order */
	uint8_t chaddr[16];
	int msgtype; /* option 53, 0 if absent (plain BOOTP) */
	int has_mask;
	uint32_t mask;
	int nrouters;
	uint32_t routers[NM_DHCP_MAXADDR];
	int ndns;
	uint32_t dns[NM_DHCP_MAXADDR];
	char hostname[64]; /* option 12 */
	char domain[128];  /* option 15 */
	char fqdn[128];    /* option 81 */
	int has_lease;
	uint32_t lease; /* option 51 */
	int has_server_id;
	uint32_t server_id; /* option 54 */
	int has_req_ip;
	uint32_t req_ip; /* option 50 */
	int nprl;
	uint8_t prl[64]; /* option 55 */
	char vendor[64]; /* option 60 */
	int client_id_len;
	uint8_t client_id[32]; /* option 61 */
	uint16_t max_size;     /* option 57 */
	int truncated;
};

int nm_dhcp_parse(const uint8_t *p, size_t len, struct nm_dhcp *out);

/* ---- DNS (also used by mDNS and LLMNR) ---------------------------------- */

#define DNS_A 1
#define DNS_NS 2
#define DNS_CNAME 5
#define DNS_PTR 12
#define DNS_HINFO 13
#define DNS_TXT 16
#define DNS_AAAA 28
#define DNS_SRV 33
#define DNS_NSEC 47
#define DNS_ANY 255

#define NM_DNS_NAMELEN 256
#define NM_DNS_MAXRR 32
enum { DNS_SEC_QD, DNS_SEC_AN, DNS_SEC_NS, DNS_SEC_AR };

struct nm_dns_rr {
	char name[NM_DNS_NAMELEN];
	uint16_t type;
	uint16_t cls;  /* with the mDNS cache-flush / unicast bit removed */
	int cls_top;   /* top bit of class (mDNS) */
	uint32_t ttl;
	uint8_t section;
	uint16_t rdlen;
	union {
		uint32_t a;
		uint8_t aaaa[16];
		char target[NM_DNS_NAMELEN]; /* PTR, CNAME, NS */
		struct {
			uint16_t prio, weight, port;
			char target[NM_DNS_NAMELEN];
		} srv;
		char txt[NM_DNS_NAMELEN]; /* TXT strings joined by ';', HINFO */
	} d;
};

struct nm_dns {
	uint16_t id;
	uint16_t flags;
	int qr, opcode, aa, tc, rcode;
	uint16_t qdcount, ancount, nscount, arcount;
	int nrr;
	struct nm_dns_rr rr[NM_DNS_MAXRR];
	int truncated;
};

int nm_dns_parse(const uint8_t *p, size_t len, struct nm_dns *out);
/* Decodes a (possibly compressed) name at *off in the message msg/len into
 * out (dotted, no trailing dot, "" for the root). Exposed for tests. */
int nm_dns_name(const uint8_t *msg, size_t len, size_t *off, char *out, size_t outsz);

/* ---- mDNS / DNS-SD ------------------------------------------------------ */

#define NM_SD_MAX 16
struct nm_sd_host {
	char name[NM_DNS_NAMELEN]; /* e.g. "nas-wd.local" */
	int v6;
	uint32_t ip4;
	uint8_t ip6[16];
};

struct nm_sd_service {
	char instance[NM_DNS_NAMELEN]; /* "Living Room" */
	char type[64];                 /* "_airplay._tcp" */
	char domain[64];               /* "local" */
	char target[NM_DNS_NAMELEN];   /* host from SRV, "" if unknown */
	uint16_t port;                 /* 0 if no SRV seen */
	char txt[NM_DNS_NAMELEN];
};

struct nm_mdns {
	int response;
	int nhost;
	struct nm_sd_host host[NM_SD_MAX];
	int nsvc;
	struct nm_sd_service svc[NM_SD_MAX];
	int nquery;
	char query[NM_SD_MAX][NM_DNS_NAMELEN];
	int truncated;
};

/* Interprets an already parsed DNS message as mDNS / DNS-SD. */
int nm_mdns_interpret(const struct nm_dns *dns, struct nm_mdns *out);
/* Convenience: parse + interpret (fuzz target). */
int nm_mdns_parse(const uint8_t *p, size_t len, struct nm_mdns *out);
/* Splits "Inst._svc._tcp.local" into parts; returns -1 if not DNS-SD shaped */
int nm_sd_split(const char *full, char *inst, size_t isz, char *type, size_t tsz,
		char *domain, size_t dsz);

/* ---- LLMNR -------------------------------------------------------------- */

struct nm_llmnr {
	int response;
	char qname[NM_DNS_NAMELEN];
	int nans;
	struct nm_sd_host ans[8];
	int truncated;
};

int nm_llmnr_parse(const uint8_t *p, size_t len, struct nm_llmnr *out);

/* ---- NetBIOS name service ------------------------------------------------ */

#define NBNS_OP_QUERY 0
#define NBNS_OP_REGISTER 5
#define NBNS_OP_RELEASE 6
#define NBNS_OP_WACK 7
#define NBNS_OP_REFRESH 8
#define NBNS_OP_MULTIHOMED 15

struct nm_nb_name {
	char name[16]; /* 15 chars, trailing spaces removed */
	uint8_t suffix;
	uint16_t flags;
};

#define NM_NBNS_MAXNAMES 16
struct nm_nbns {
	uint16_t id;
	int response;
	int opcode;
	int rcode;
	int has_q;
	struct nm_nb_name q;
	int has_rr;
	struct nm_nb_name rr; /* name of the first answer/additional record */
	uint16_t rr_type;     /* 0x20 NB, 0x21 NBSTAT */
	int naddr;
	uint32_t addr[4];
	uint16_t addr_flags[4];
	int nnames; /* node status response */
	struct nm_nb_name names[NM_NBNS_MAXNAMES];
	uint8_t unit_id[6];
	int truncated;
};

int nm_nbns_parse(const uint8_t *p, size_t len, struct nm_nbns *out);
/* Decodes a 32-byte first-level encoded NetBIOS name. */
int nm_nb_decode(const uint8_t enc[32], struct nm_nb_name *out);

/* ---- SSDP --------------------------------------------------------------- */

enum { SSDP_NOTIFY = 1, SSDP_MSEARCH, SSDP_RESPONSE };
struct nm_ssdp {
	int kind;
	char nt[128];  /* NOTIFY: NT */
	char nts[48];  /* ssdp:alive / ssdp:byebye */
	char st[128];  /* M-SEARCH / response: ST */
	char usn[192];
	char location[192];
	char server[128];
	char man[48];
	uint32_t max_age;
};

int nm_ssdp_parse(const uint8_t *p, size_t len, struct nm_ssdp *out);

/* ---- STP / RSTP --------------------------------------------------------- */

struct nm_stp {
	uint16_t proto;
	uint8_t version; /* 0 STP, 2 RSTP, 3 MSTP */
	uint8_t type;    /* 0x00 config, 0x80 TCN, 0x02 RST/MST */
	uint8_t flags;
	uint16_t root_prio;
	uint8_t root_mac[6];
	uint32_t root_cost;
	uint16_t bridge_prio;
	uint8_t bridge_mac[6];
	uint16_t port_id;
	uint16_t msg_age, max_age, hello, fwd_delay; /* 1/256 s */
};

int nm_stp_parse(const uint8_t *p, size_t len, struct nm_stp *out);

/* ---- LLDP --------------------------------------------------------------- */

#define LLDP_CAP_BRIDGE 0x0004
#define LLDP_CAP_WLAN_AP 0x0008
#define LLDP_CAP_ROUTER 0x0010
#define LLDP_CAP_PHONE 0x0020
#define LLDP_CAP_STATION 0x0080

struct nm_lldp {
	uint8_t chassis_subtype;
	uint8_t chassis[64];
	size_t chassis_len;
	char chassis_str[130]; /* printable: MAC as aa:bb.., else text or hex */
	uint8_t port_subtype;
	uint8_t port[64];
	size_t port_len;
	char port_str[130];
	uint16_t ttl;
	char port_desc[128];
	char sysname[128];
	char sysdesc[256];
	uint16_t caps, caps_enabled;
	int has_mgmt4;
	uint32_t mgmt4;
	int has_pvid;
	uint16_t pvid;
	int truncated;
};

int nm_lldp_parse(const uint8_t *p, size_t len, struct nm_lldp *out);

/* ---- CDP ---------------------------------------------------------------- */

#define CDP_CAP_ROUTER 0x01
#define CDP_CAP_TBRIDGE 0x02
#define CDP_CAP_SRBRIDGE 0x04
#define CDP_CAP_SWITCH 0x08
#define CDP_CAP_HOST 0x10

struct nm_cdp {
	uint8_t version, ttl;
	char devid[128];
	char portid[64];
	char platform[128];
	char swver[256];
	uint32_t caps;
	int naddr;
	uint32_t addr[4];
	int has_native_vlan;
	uint16_t native_vlan;
	char vtp_domain[64];
	int truncated;
};

int nm_cdp_parse(const uint8_t *p, size_t len, struct nm_cdp *out);

/* ---- OSPFv2 ------------------------------------------------------------- */

#define NM_OSPF_MAXNBR 16
struct nm_ospf {
	uint8_t version, type;
	uint16_t pkt_len;
	uint32_t router_id, area_id;
	uint16_t auth_type;
	/* hello (type 1) */
	uint32_t mask;
	uint16_t hello_int;
	uint8_t options, prio;
	uint32_t dead_int;
	uint32_t dr, bdr;
	int nnbr;
	uint32_t nbr[NM_OSPF_MAXNBR];
	int truncated;
};

int nm_ospf_parse(const uint8_t *p, size_t len, struct nm_ospf *out);

/* ---- RIP ---------------------------------------------------------------- */

#define NM_RIP_MAXRTE 25
struct nm_rip_rte {
	uint16_t afi, tag;
	uint32_t addr, mask, nexthop, metric;
};

struct nm_rip {
	uint8_t cmd; /* 1 request, 2 response */
	uint8_t version;
	int auth;
	int nrte;
	struct nm_rip_rte rte[NM_RIP_MAXRTE];
	int truncated;
};

int nm_rip_parse(const uint8_t *p, size_t len, struct nm_rip *out);

/* ---- VRRP --------------------------------------------------------------- */

#define NM_VRRP_MAXIP 8
struct nm_vrrp {
	uint8_t version; /* 2 or 3 */
	uint8_t type;    /* 1 = advertisement */
	uint8_t vrid;
	uint8_t prio;
	uint8_t count;
	uint16_t adv_int; /* v2: seconds, v3: centiseconds */
	int v6;
	int nip;
	uint32_t ip4[NM_VRRP_MAXIP];
	uint8_t ip6[NM_VRRP_MAXIP][16];
	int truncated;
};

/* is_ipv6 tells which address family follows (carried by the IP layer). */
int nm_vrrp_parse(const uint8_t *p, size_t len, int is_ipv6, struct nm_vrrp *out);

#endif
