/* Inference engine: observations -> model (entities, links, confidence,
 * evidence). Each heuristic is documented in docs/DESIGN.md section 5;
 * weights here must match that table. */
#include "infer.h"
#include "evidence.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

/* ---------------------------------------------------------- weights --- */

#define W_DHCP_MASK 0.80
#define W_RA_PREFIX 0.85
#define W_OSPF_MASK 0.70
#define W_RIP_ROUTE 0.45
#define W_ARP_SPAN 0.35
#define W_ARP_SPAN_ONE 0.20
#define W_BCAST_DST 0.40
#define W_DHCP_ROUTER 0.70
#define W_OFFLINK_MIN 0.40
#define W_OFFLINK_SPAN 0.35
#define W_RA_ROUTER 0.70
#define W_VRRP_GW 0.50
#define P_GW_MISMATCH 0.60
#define W_DHCP_SERVER 0.85
#define W_DHCP_DNS 0.50
#define W_DNS_RESPONSE 0.70
#define W_RA_RDNSS 0.50
#define W_STP_BPDU 0.75
#define W_STP_BPDU_HOST 0.55
#define W_STP_ROOT 0.40
#define W_LLDP_CHASSIS 0.85
#define W_OSPF_HELLO 0.85
#define W_OSPF_NEIGHBOR 0.40
#define W_RIP_RESPONSE 0.80
#define W_VRRP_ADVERT 0.80
#define W_LLDP_ROUTER 0.60
#define W_DOT1Q 0.90
#define W_CDP_NATIVE 0.60
#define W_L2_TX 0.90
#define W_L2_RX 0.40
#define W_ARP_BIND 0.85
#define W_IP_SRC 0.70
#define W_DHCP_LEASE 0.80
#define W_NDP_BIND 0.80
#define W_IP6_SRC 0.60
#define W_DHCP_CLIENT 0.70

static const double name_w[NS_COUNT] = {
	[NS_DHCP] = 0.60, [NS_DHCP_FQDN] = 0.55, [NS_MDNS] = 0.70, [NS_NBNS] = 0.60,
	[NS_LLMNR] = 0.55, [NS_DNS_A] = 0.45, [NS_DNS_PTR] = 0.50, [NS_LLDP] = 0.80,
	[NS_CDP] = 0.80,
};
static const double svc_w[SS_COUNT] = {
	[SS_DNSSD] = 0.70, [SS_SSDP] = 0.60, [SS_TCP] = 0.55, [SS_NBNS] = 0.40,
};

/* ---------------------------------------------------------- claims --- */

struct claim {
	char *key;
	struct evl e;
	struct json *attrs; /* extra fields merged into the JSON object */
};

typedef VEC(struct claim) claimv;

static struct claim *claim_get(claimv *cv, const char *key)
{
	for (size_t i = 0; i < cv->n; i++)
		if (!strcmp(cv->v[i].key, key))
			return &cv->v[i];
	struct claim c;
	memset(&c, 0, sizeof(c));
	c.key = xstrdup(key);
	evl_init(&c.e);
	c.attrs = json_obj();
	VEC_PUSH(*cv, c);
	return &cv->v[cv->n - 1];
}

static struct claim *claim_find(const claimv *cv, const char *key)
{
	for (size_t i = 0; i < cv->n; i++)
		if (!strcmp(cv->v[i].key, key))
			return &cv->v[i];
	return NULL;
}

static void claims_free(claimv *cv)
{
	for (size_t i = 0; i < cv->n; i++) {
		free(cv->v[i].key);
		evl_free(&cv->v[i].e);
		json_free(cv->v[i].attrs);
	}
	VEC_FREE(*cv);
}

/* ---------------------------------------------------------- entities --- */

struct subnet {
	uint16_t vid;
	int v6;
	uint32_t net;
	int plen;
	uint8_t net6[16];
	int remote;
	struct evl e;
	char cidr[64];
	char id[96];
	int dropped;
	uint32_t members;
};

struct host {
	int has_mac;
	uint8_t mac[6];
	uint32_t key_ip; /* hosts known only by an IPv4 address */
	int remote;
	int is_virtual;
	uint16_t vid; /* VLAN of key_ip hosts */
	const struct station *st;
	struct evl exist;
	claimv ip4, ip6, names, roles, services, os, addressing;
	char id[80];
};

struct sw {
	char key[160];
	int seen;
	int has_mac;
	uint8_t mac[6];
	uint8_t src_mac[6];
	char kind[24];
	char name[128];
	char desc[256];
	char platform[128];
	char bridge_id[64];
	int has_mgmt;
	uint32_t mgmt;
	uint16_t vid;
	struct host *same;
	struct evl e;
	char id[180];
};

struct rtr {
	uint32_t rid;
	uint16_t vid;
	struct evl e;
	char id[64];
	uint32_t area;
};

struct vrrpg {
	uint16_t vid;
	uint8_t vrid;
	int nvip;
	uint32_t vip[8];
	struct evl e;
	char id[64];
	struct json *members;
};

struct ctx {
	const struct obs *o;
	VEC(struct subnet) sn;
	VEC(struct host *) hosts;
	VEC(struct sw) sws;
	VEC(struct rtr) rtrs;
	VEC(struct vrrpg) vrrps;
	struct json *links;
	struct json *notes;
};

static void subnet_id(struct subnet *s)
{
	char a[46];
	if (s->v6) {
		fmt_ip6(a, s->net6);
	} else {
		fmt_ip4(a, s->net);
	}
	snprintf(s->cidr, sizeof(s->cidr), "%s/%d", a, s->plen);
	if (s->vid)
		snprintf(s->id, sizeof(s->id), "subnet:%s@vlan%u", s->cidr, s->vid);
	else
		snprintf(s->id, sizeof(s->id), "subnet:%s", s->cidr);
}

static struct subnet *subnet_get4(struct ctx *c, uint16_t vid, uint32_t net, int plen, int remote)
{
	net &= plen_to_mask(plen);
	for (size_t i = 0; i < c->sn.n; i++) {
		struct subnet *s = &c->sn.v[i];
		if (!s->v6 && s->vid == vid && s->net == net && s->plen == plen) {
			if (!remote)
				s->remote = 0;
			return s;
		}
	}
	VEC_PUSH_ZERO(c->sn);
	struct subnet *s = &c->sn.v[c->sn.n - 1];
	s->vid = vid;
	s->net = net;
	s->plen = plen;
	s->remote = remote;
	evl_init(&s->e);
	subnet_id(s);
	return s;
}

static struct subnet *subnet_get6(struct ctx *c, uint16_t vid, const uint8_t *pfx, int plen)
{
	uint8_t net[16];
	memset(net, 0, 16);
	for (int i = 0; i < 16; i++) {
		int bits = plen - i * 8;
		if (bits >= 8)
			net[i] = pfx[i];
		else if (bits > 0)
			net[i] = (uint8_t)(pfx[i] & (0xff << (8 - bits)));
	}
	for (size_t i = 0; i < c->sn.n; i++) {
		struct subnet *s = &c->sn.v[i];
		if (s->v6 && s->vid == vid && s->plen == plen && !memcmp(s->net6, net, 16))
			return s;
	}
	VEC_PUSH_ZERO(c->sn);
	struct subnet *s = &c->sn.v[c->sn.n - 1];
	s->vid = vid;
	s->v6 = 1;
	memcpy(s->net6, net, 16);
	s->plen = plen;
	evl_init(&s->e);
	subnet_id(s);
	return s;
}

/* Most specific local IPv4 subnet of vid containing ip. */
static struct subnet *subnet_of(const struct ctx *c, uint16_t vid, uint32_t ip)
{
	struct subnet *best = NULL;
	for (size_t i = 0; i < c->sn.n; i++) {
		struct subnet *s = &c->sn.v[i];
		if (s->v6 || s->dropped || s->remote || s->vid != vid)
			continue;
		if ((ip & plen_to_mask(s->plen)) == s->net && (!best || s->plen > best->plen))
			best = s;
	}
	return best;
}

static struct subnet *subnet6_of(const struct ctx *c, uint16_t vid, const uint8_t *ip)
{
	for (size_t i = 0; i < c->sn.n; i++) {
		struct subnet *s = &c->sn.v[i];
		if (!s->v6 || s->dropped || s->vid != vid)
			continue;
		int ok = 1;
		for (int b = 0; b < s->plen && ok; b++)
			if (((ip[b / 8] ^ s->net6[b / 8]) >> (7 - b % 8)) & 1)
				ok = 0;
		if (ok)
			return s;
	}
	return NULL;
}

static int vid_has_subnets(const struct ctx *c, uint16_t vid)
{
	for (size_t i = 0; i < c->sn.n; i++)
		if (!c->sn.v[i].v6 && !c->sn.v[i].dropped && !c->sn.v[i].remote &&
		    c->sn.v[i].vid == vid)
			return 1;
	return 0;
}

/* Is ip on the observed link? Falls back to RFC 1918 when nothing better is
 * known for this VLAN. */
static int on_link(const struct ctx *c, uint16_t vid, uint32_t ip)
{
	if (ip4_is_special(ip))
		return 0;
	if (vid_has_subnets(c, vid))
		return subnet_of(c, vid, ip) != NULL;
	return ip4_is_private(ip) && (ip >> 16) != (169u << 8 | 254);
}

static struct subnet *primary_subnet(const struct ctx *c, uint16_t vid)
{
	struct subnet *best = NULL;
	double bc = -1;
	for (size_t i = 0; i < c->sn.n; i++) {
		struct subnet *s = &c->sn.v[i];
		if (s->v6 || s->dropped || s->remote || s->vid != vid)
			continue;
		double cf = evl_conf(&s->e);
		if (cf > bc) {
			bc = cf;
			best = s;
		}
	}
	return best;
}

/* ------------------------------------------------------------ hosts --- */

static struct host *host_new(struct ctx *c)
{
	struct host *h = xcalloc(1, sizeof(*h));
	evl_init(&h->exist);
	VEC_PUSH(c->hosts, h);
	return h;
}

static struct host *host_by_mac(const struct ctx *c, const uint8_t mac[6])
{
	for (size_t i = 0; i < c->hosts.n; i++)
		if (c->hosts.v[i]->has_mac && !memcmp(c->hosts.v[i]->mac, mac, 6))
			return c->hosts.v[i];
	return NULL;
}

/* Host owning ip in vid, preferring the highest-confidence binding. */
static struct host *host_by_ip(const struct ctx *c, uint16_t vid, uint32_t ip)
{
	char a[16];
	fmt_ip4(a, ip);
	struct host *best = NULL;
	double bc = -1;
	for (size_t i = 0; i < c->hosts.n; i++) {
		struct host *h = c->hosts.v[i];
		struct claim *cl = claim_find(&h->ip4, a);
		if (!cl)
			continue;
		double v = json_get_num(cl->attrs, "_vid", 0);
		if ((uint16_t)v != vid && !h->remote)
			continue;
		double cf = evl_conf(&cl->e);
		if (cf > bc) {
			bc = cf;
			best = h;
		}
	}
	return best;
}

static struct claim *add_ip4(struct host *h, uint16_t vid, uint32_t ip)
{
	char a[16];
	fmt_ip4(a, ip);
	struct claim *cl = claim_get(&h->ip4, a);
	json_set(cl->attrs, "_vid", json_num(vid));
	return cl;
}

/* Returns the host for ip, creating an IP-only host if needed. */
static struct host *host_for_ip(struct ctx *c, uint16_t vid, uint32_t ip)
{
	struct host *h = host_by_ip(c, vid, ip);
	if (h)
		return h;
	h = host_new(c);
	h->key_ip = ip;
	h->vid = vid;
	h->remote = !on_link(c, vid, ip);
	add_ip4(h, vid, ip);
	return h;
}

static void host_id(struct host *h)
{
	char m[18], a[16];
	if (h->has_mac) {
		fmt_mac(m, h->mac);
		snprintf(h->id, sizeof(h->id), "host:%s", m);
	} else {
		fmt_ip4(a, h->key_ip);
		if (h->vid)
			snprintf(h->id, sizeof(h->id), "host:ip:%s@vlan%u", a, h->vid);
		else
			snprintf(h->id, sizeof(h->id), "host:ip:%s", a);
	}
}

static void host_free(struct host *h)
{
	evl_free(&h->exist);
	claims_free(&h->ip4);
	claims_free(&h->ip6);
	claims_free(&h->names);
	claims_free(&h->roles);
	claims_free(&h->services);
	claims_free(&h->os);
	claims_free(&h->addressing);
	free(h);
}

static uint16_t host_vid(const struct host *h)
{
	if (!h->st)
		return h->vid;
	if (h->st->untagged || h->st->nvid == 0)
		return 0;
	return h->st->vid[0];
}

static void link_add(struct ctx *c, const char *from, const char *to, const char *kind,
		     double conf, struct json *evidence)
{
	struct json *l = json_push(c->links, json_obj());
	json_set(l, "from", json_str(from));
	json_set(l, "to", json_str(to));
	json_set(l, "kind", json_str(kind));
	json_set(l, "confidence", json_num(conf));
	json_set(l, "evidence", evidence ? evidence : json_arr());
}

/* ------------------------------------------------------- 1. subnets --- */

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return x < y ? -1 : x > y;
}

static void infer_subnets(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[16], b[16];

	for (size_t i = 0; i < o->dhcps.n; i++) {
		const struct dhcp_server *d = &o->dhcps.v[i];
		int plen = d->has_mask ? mask_to_plen(d->mask) : -1;
		if (plen < 8 || plen > 30)
			continue;
		uint32_t ref = d->pool_lo ? d->pool_lo : d->nrouters ? d->routers[0] : d->ip;
		struct subnet *s = subnet_get4(c, d->vid, ref, plen, 0);
		struct seen sn = d->offer;
		seen_merge(&sn, &d->ack);
		fmt_ip4(a, d->mask);
		fmt_ip4(b, d->server_id);
		ev_add(&s->e, "dhcp_mask", W_DHCP_MASK, &sn, "DHCP option 1 %s from server %s", a, b);
	}
	for (size_t i = 0; i < o->ospf.n; i++) {
		const struct ospf_fact *f = &o->ospf.v[i];
		int plen = mask_to_plen(f->mask);
		if (plen < 8 || plen > 32)
			continue;
		struct subnet *s = subnet_get4(c, f->vid, f->src_ip, plen, 0);
		fmt_ip4(a, f->mask);
		fmt_ip4(b, f->src_ip);
		ev_add(&s->e, "ospf_mask", W_OSPF_MASK, &f->s, "OSPF hello network mask %s from %s", a, b);
	}
	for (size_t i = 0; i < o->ra.n; i++) {
		const struct ra_fact *f = &o->ra.v[i];
		for (int k = 0; k < f->npfx; k++) {
			if (f->pfx[k].plen < 16 || f->pfx[k].plen > 128 || !(f->pfx[k].flags & 0x80))
				continue;
			struct subnet *s = subnet_get6(c, f->vid, f->pfx[k].prefix, f->pfx[k].plen);
			char m[18];
			fmt_mac(m, f->src_mac);
			ev_add(&s->e, "ra_prefix", W_RA_PREFIX, &f->s,
			       "IPv6 router advertisement prefix %s from %s", s->cidr, m);
		}
	}

	/* ARP span: group ARP senders per VLAN and /24 */
	VEC(uint32_t) ips;
	ips.v = NULL;
	ips.n = ips.cap = 0;
	uint16_t vids[64];
	int nv = 0;
	for (size_t i = 0; i < o->ip4.n; i++) {
		int have = 0;
		for (int k = 0; k < nv; k++)
			if (vids[k] == o->ip4.v[i].vid)
				have = 1;
		if (!have && nv < 64)
			vids[nv++] = o->ip4.v[i].vid;
	}
	for (int k = 0; k < nv; k++) {
		ips.n = 0;
		for (size_t i = 0; i < o->ip4.n; i++) {
			const struct ip4info *f = &o->ip4.v[i];
			if (f->vid == vids[k] && f->arp.count && !ip4_is_special(f->ip) &&
			    (f->ip >> 16) != (169u << 8 | 254))
				VEC_PUSH(ips, f->ip);
		}
		if (!ips.n)
			continue;
		nm_qsort(ips.v, ips.n, sizeof(uint32_t), cmp_u32);
		size_t i = 0;
		while (i < ips.n) {
			uint32_t net24 = ips.v[i] & 0xffffff00u;
			size_t j = i;
			while (j < ips.n && (ips.v[j] & 0xffffff00u) == net24)
				j++;
			size_t cnt = j - i;
			struct subnet *cover = NULL;
			for (size_t s = 0; s < c->sn.n; s++) {
				struct subnet *x = &c->sn.v[s];
				if (!x->v6 && x->vid == vids[k] &&
				    (ips.v[i] & plen_to_mask(x->plen)) == x->net &&
				    (!cover || x->plen > cover->plen))
					cover = x;
			}
			struct seen sn = { (uint32_t)cnt, 0, 0 };
			fmt_ip4(a, ips.v[i]);
			fmt_ip4(b, ips.v[j - 1]);
			if (cover) {
				ev_add(&cover->e, "arp_span", W_ARP_SPAN, &sn,
				       "%zu ARP-announced addresses inside (%s .. %s)", cnt, a, b);
			} else {
				struct subnet *s = subnet_get4(c, vids[k], net24, 24, 0);
				ev_add(&s->e, "arp_span", cnt > 1 ? W_ARP_SPAN : W_ARP_SPAN_ONE, &sn,
				       "%zu ARP-announced addresses in %s .. %s, /24 assumed", cnt, a, b);
			}
			i = j;
		}
	}
	VEC_FREE(ips);

	/* directed broadcasts confirm the mask */
	for (size_t i = 0; i < o->ip4.n; i++) {
		const struct ip4info *f = &o->ip4.v[i];
		if (!f->bcast_dst.count || ip4_is_special(f->ip))
			continue;
		fmt_ip4(a, f->ip);
		for (size_t s = 0; s < c->sn.n; s++) {
			struct subnet *x = &c->sn.v[s];
			if (x->v6 || x->vid != f->vid || x->plen > 30)
				continue;
			uint32_t bc = x->net | ~plen_to_mask(x->plen);
			if (bc == f->ip)
				ev_add(&x->e, "bcast_dst", W_BCAST_DST, &f->bcast_dst,
				       "traffic to directed broadcast %s", a);
		}
	}

	/* RIP: remote subnets */
	for (size_t i = 0; i < o->rip.n; i++) {
		const struct rip_fact *f = &o->rip.v[i];
		for (int k = 0; k < f->nrte; k++) {
			int plen = f->rte[k].mask ? mask_to_plen(f->rte[k].mask) : -1;
			if (plen < 0) {
				/* RIPv1: classful */
				uint32_t ad = f->rte[k].addr;
				plen = (ad >> 31) == 0 ? 8 : (ad >> 30) == 2 ? 16 : 24;
			}
			if (plen < 1 || f->rte[k].metric >= 16)
				continue;
			struct subnet *s = subnet_get4(c, f->vid, f->rte[k].addr, plen, 1);
			fmt_ip4(a, f->src_ip);
			ev_add(&s->e, "rip_route", W_RIP_ROUTE, &f->s, "RIPv%u route from %s, metric %u",
			       f->version, a, f->rte[k].metric);
		}
	}

	/* Drop weak candidates that overlap a stronger local one. */
	for (size_t i = 0; i < c->sn.n; i++) {
		struct subnet *x = &c->sn.v[i];
		if (x->v6)
			continue;
		for (size_t j = 0; j < c->sn.n; j++) {
			struct subnet *y = &c->sn.v[j];
			if (i == j || y->v6 || y->dropped || x->vid != y->vid)
				continue;
			int pl = x->plen < y->plen ? x->plen : y->plen;
			if ((x->net & plen_to_mask(pl)) != (y->net & plen_to_mask(pl)))
				continue;
			double cx = evl_conf(&x->e), cy = evl_conf(&y->e);
			if (cy > cx || (cy == cx && j < i)) {
				if (x->remote && !y->remote)
					continue; /* a remote route may be more specific */
				x->dropped = 1;
				evl_merge(&y->e, &x->e);
				break;
			}
		}
	}
}

/* --------------------------------------------------------- 2. hosts --- */

static int is_vrrp_mac(const uint8_t *m)
{
	return m[0] == 0 && m[1] == 0 && m[2] == 0x5e && m[3] == 0 && (m[4] == 1 || m[4] == 2);
}

/* The MAC that sent most of an address's packets, ignoring VRRP virtual MACs:
 * a VRRP master sends its advertisements from the virtual MAC with its own
 * real address as source, which must not bind that address to the group. */
static const struct macref *top_real_mac(const struct macref *r, double *share)
{
	const struct macref *best = NULL;
	uint64_t total = 0;
	for (int i = 0; i < NM_MACREF; i++) {
		if (!r[i].count || is_vrrp_mac(r[i].mac))
			continue;
		total += r[i].count;
		if (!best || r[i].count > best->count)
			best = &r[i];
	}
	*share = best && total ? (double)best->count / (double)total : 0;
	return best;
}

/* A MAC that only ever sent bridge control frames (BPDUs, or LLDP/CDP
 * describing a bridge) and received nothing is a switch port, not a host: it is
 * described by the switch entity instead. */
static int is_switch_port(const struct obs *o, const struct station *st)
{
	if (!st->tx.count || st->l2ctl_tx != st->tx.count || st->rx.count)
		return 0;
	if (st->stp_tx)
		return 1;
	for (size_t i = 0; i < o->lldp.n; i++)
		if (!memcmp(o->lldp.v[i].src_mac, st->mac, 6) &&
		    (o->lldp.v[i].caps & (CAPN_BRIDGE | CAPN_AP)))
			return 1;
	return 0;
}

static void infer_hosts(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[46];
	for (size_t i = 0; i < o->st.n; i++) {
		const struct station *st = &o->st.v[i];
		if (mac_is_multicast(st->mac) || mac_is_zero(st->mac))
			continue;
		if (is_switch_port(o, st))
			continue;
		struct host *h = host_new(c);
		h->has_mac = 1;
		memcpy(h->mac, st->mac, 6);
		h->st = st;
		h->is_virtual = is_vrrp_mac(st->mac);
		if (st->tx.count)
			ev_add(&h->exist, "l2_tx", W_L2_TX, &st->tx, "sent %u frames", st->tx.count);
		else if (st->rx.count)
			ev_add(&h->exist, "l2_rx", W_L2_RX, &st->rx,
			       "only seen as destination of %u unicast frames", st->rx.count);
		if (st->dhcp_client.count) {
			struct claim *ad = claim_get(&h->addressing, "dhcp");
			ev_add(&ad->e, "dhcp_client", W_DHCP_CLIENT, &st->dhcp_client,
			       "sent DHCP client messages");
		}
	}
	/* IPv4 bindings */
	for (size_t i = 0; i < o->ip4.n; i++) {
		const struct ip4info *f = &o->ip4.v[i];
		if (!on_link(c, f->vid, f->ip))
			continue;
		fmt_ip4(a, f->ip);
		if (f->arp.count) {
			struct host *h = host_by_mac(c, f->arp_mac);
			if (h) {
				struct claim *cl = add_ip4(h, f->vid, f->ip);
				ev_add(&cl->e, "arp", W_ARP_BIND, &f->arp, "ARP sender %s", a);
				if (f->arp_macs > 1)
					ev_penalty(&cl->e, "arp_conflict", 0.7, NULL,
						   "%d different MACs claimed %s", f->arp_macs, a);
			}
		}
		double share;
		const struct macref *top = top_real_mac(f->src_mac, &share);
		if (top && f->as_src.count) {
			struct host *h = host_by_mac(c, top->mac);
			if (h) {
				struct claim *cl = add_ip4(h, f->vid, f->ip);
				ev_add(&cl->e, "ip_src", W_IP_SRC * share, &f->as_src,
				       "source of %u IPv4 packets from %s (%.0f%% of them)", top->count, a,
				       share * 100);
			}
		}
	}
	for (size_t i = 0; i < o->leases.n; i++) {
		const struct dhcp_lease *l = &o->leases.v[i];
		struct host *h = host_by_mac(c, l->chaddr);
		if (!h)
			continue;
		fmt_ip4(a, l->ip);
		struct claim *cl = add_ip4(h, l->vid, l->ip);
		ev_add(&cl->e, "dhcp_lease", W_DHCP_LEASE, &l->s, "DHCP ACK assigned %s", a);
		struct claim *ad = claim_get(&h->addressing, "dhcp");
		ev_add(&ad->e, "dhcp_lease", W_DHCP_LEASE, &l->s, "DHCP ACK assigned %s", a);
	}
	/* IPv6 bindings */
	for (size_t i = 0; i < o->ip6.n; i++) {
		const struct ip6info *f = &o->ip6.v[i];
		fmt_ip6(a, f->ip);
		int local = ip6_is_linklocal(f->ip) || subnet6_of(c, f->vid, f->ip);
		if (!local)
			continue;
		if (f->nd.count) {
			struct host *h = host_by_mac(c, f->nd_mac);
			if (h) {
				struct claim *cl = claim_get(&h->ip6, a);
				ev_add(&cl->e, "ndp", W_NDP_BIND, &f->nd, "neighbor discovery for %s", a);
			}
		}
		double share;
		const struct macref *top = top_real_mac(f->src_mac, &share);
		if (top && f->as_src.count) {
			struct host *h = host_by_mac(c, top->mac);
			if (h) {
				struct claim *cl = claim_get(&h->ip6, a);
				ev_add(&cl->e, "ip6_src", W_IP6_SRC * share, &f->as_src,
				       "source of %u IPv6 packets from %s", top->count, a);
			}
		}
	}
	/* addressing: static when an address is used but DHCP never seen */
	double dur = o->last_ts - o->first_ts;
	for (size_t i = 0; i < c->hosts.n; i++) {
		struct host *h = c->hosts.v[i];
		if (!h->ip4.n || claim_find(&h->addressing, "dhcp") || h->is_virtual)
			continue;
		struct claim *ad = claim_get(&h->addressing, "static");
		struct seen sn = { 1, o->first_ts, o->last_ts };
		ev_add(&ad->e, "no_dhcp", dur >= 600 ? 0.35 : 0.2, &sn,
		       "address in use, no DHCP exchange seen in %.0f s of capture", dur);
	}
}

/* --------------------------------------------- 3. names & services --- */

static struct host *host_for_fact(struct ctx *c, uint16_t vid, int has_mac, const uint8_t *mac,
				  int has_ip4, uint32_t ip4)
{
	struct host *h = NULL;
	if (has_ip4 && on_link(c, vid, ip4))
		h = host_by_ip(c, vid, ip4);
	if (!h && has_mac)
		h = host_by_mac(c, mac);
	return h;
}

static void norm_name(char *dst, size_t dsz, const char *src)
{
	snprintf(dst, dsz, "%s", src);
	for (char *p = dst; *p; p++)
		if (*p >= 'A' && *p <= 'Z')
			*p = (char)(*p - 'A' + 'a');
	size_t l = strlen(dst);
	if (l && dst[l - 1] == '.')
		dst[l - 1] = 0;
}

static const char *port_name(int proto_tcp, uint16_t port)
{
	static const struct {
		uint16_t port;
		const char *name;
	} t[] = { { 21, "ftp" },      { 22, "ssh" },        { 23, "telnet" },   { 25, "smtp" },
		  { 53, "dns" },      { 80, "http" },       { 110, "pop3" },    { 139, "netbios-ssn" },
		  { 143, "imap" },    { 443, "https" },     { 445, "smb" },     { 515, "printer" },
		  { 548, "afp" },     { 554, "rtsp" },      { 631, "ipp" },     { 993, "imaps" },
		  { 1883, "mqtt" },   { 2049, "nfs" },      { 3306, "mysql" },  { 3389, "rdp" },
		  { 5000, "upnp" },   { 5432, "postgresql" }, { 5900, "vnc" },  { 8008, "http-alt" },
		  { 8080, "http-alt" }, { 8443, "https-alt" }, { 9100, "jetdirect" } };
	(void)proto_tcp;
	for (size_t i = 0; i < ARRAY_LEN(t); i++)
		if (t[i].port == port)
			return t[i].name;
	return NULL;
}

static void infer_names_services(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[46], key[256], nm[160];
	for (size_t i = 0; i < o->names.n; i++) {
		const struct name_fact *f = &o->names.v[i];
		struct host *h = host_for_fact(c, f->vid, f->has_mac, f->mac, f->has_ip4, f->ip4);
		if (!h && f->has_ip6) {
			fmt_ip6(a, f->ip6);
			for (size_t k = 0; k < c->hosts.n && !h; k++)
				if (claim_find(&c->hosts.v[k]->ip6, a))
					h = c->hosts.v[k];
		}
		if (!h)
			continue;
		/* short form for comparisons: "nas-wd.home.lan" and "NAS-WD" agree */
		norm_name(nm, sizeof(nm), f->name);
		char *dot = strchr(nm, '.');
		if (dot && f->src != NS_LLDP && f->src != NS_CDP)
			*dot = 0;
		if (!nm[0])
			continue;
		struct claim *cl = claim_get(&h->names, nm);
		if (!json_get(cl->attrs, "name"))
			json_set(cl->attrs, "name", json_str(nm));
		if (strcasecmp(f->name, nm) && !json_get(cl->attrs, "fqdn") && strchr(f->name, '.'))
			json_set(cl->attrs, "fqdn", json_str(f->name));
		struct json *srcs = json_get_arr(cl->attrs, "sources");
		if (!srcs)
			srcs = json_set(cl->attrs, "sources", json_arr());
		int have = 0;
		for (size_t k = 0; k < json_len(srcs); k++)
			if (!strcmp(json_at(srcs, k)->s, name_src_str[f->src]))
				have = 1;
		if (!have)
			json_push(srcs, json_str(name_src_str[f->src]));
		if (f->has_ip4)
			fmt_ip4(a, f->ip4);
		else if (f->has_ip6)
			fmt_ip6(a, f->ip6);
		else
			snprintf(a, sizeof(a), "-");
		const char *what = f->src == NS_DHCP ? "DHCP option 12 hostname"
				   : f->src == NS_DHCP_FQDN ? "DHCP option 81 FQDN"
				   : f->src == NS_MDNS ? "mDNS answer"
				   : f->src == NS_NBNS ? "NetBIOS name"
				   : f->src == NS_LLMNR ? "LLMNR answer"
				   : f->src == NS_DNS_A ? "DNS A answer"
				   : f->src == NS_DNS_PTR ? "DNS PTR answer"
							  : "discovery protocol name";
		static const char *const kinds[NS_COUNT] = {
			"dhcp_hostname", "dhcp_fqdn", "mdns_a", "nbns_reg", "llmnr_resp",
			"dns_a", "dns_ptr", "lldp_sysname", "cdp_devid",
		};
		ev_add(&cl->e, kinds[f->src], name_w[f->src], &f->s, "%s \"%s\" (%s)", what, f->name, a);
	}

	for (size_t i = 0; i < o->svcs.n; i++) {
		const struct svc_fact *f = &o->svcs.v[i];
		struct host *h;
		if (f->src == SS_TCP && !on_link(c, f->vid, f->ip4) && vid_has_subnets(c, f->vid)) {
			/* a SYN-ACK from an off-link address: the listener is the remote
			 * host, the source MAC only the router that forwarded it */
			h = host_for_ip(c, f->vid, f->ip4);
		} else {
			h = host_for_fact(c, f->vid, f->has_mac && f->src != SS_DNSSD, f->mac, 1, f->ip4);
			if (!h && f->has_mac)
				h = host_by_mac(c, f->mac);
		}
		if (!h)
			continue;
		char name[96], proto[8] = "tcp";
		const char *instance = f->instance;
		uint16_t port = f->port;
		if (f->src == SS_DNSSD) {
			/* "_smb._tcp" -> "smb" */
			snprintf(name, sizeof(name), "%s", f->type + (f->type[0] == '_'));
			char *p = strstr(name, "._");
			if (p) {
				snprintf(proto, sizeof(proto), "%.3s", p + 2);
				*p = 0;
			}
		} else if (f->src == SS_SSDP) {
			/* urn:schemas-upnp-org:device:MediaRenderer:1 -> upnp:MediaRenderer */
			const char *t = f->type;
			const char *k = strstr(t, ":device:");
			if (!k)
				k = strstr(t, ":service:");
			if (k) {
				k = strchr(k + 1, ':') + 1;
				snprintf(name, sizeof(name), "upnp:%s", k);
				char *last = strrchr(name, ':');
				if (last && last != name + 4 && strspn(last + 1, "0123456789") == strlen(last + 1))
					*last = 0;
			} else {
				snprintf(name, sizeof(name), "upnp");
			}
		} else if (f->src == SS_TCP) {
			const char *pn = port_name(1, port);
			snprintf(name, sizeof(name), "%s", pn ? pn : f->type);
		} else {
			snprintf(name, sizeof(name), "%s", f->type);
		}
		snprintf(key, sizeof(key), "%s|%s|%u", name, proto, port);
		/* a TCP listener on a port a richer source already described */
		if (f->src == SS_TCP) {
			for (size_t k = 0; k < h->services.n; k++) {
				struct claim *x = &h->services.v[k];
				if (json_get_num(x->attrs, "port", -1) == (double)port &&
				    !strcmp(json_get_str(x->attrs, "proto") ? json_get_str(x->attrs, "proto") : "", "tcp")) {
					snprintf(key, sizeof(key), "%s", x->key);
					break;
				}
			}
		}
		struct claim *cl = claim_get(&h->services, key);
		if (!json_get(cl->attrs, "name")) {
			json_set(cl->attrs, "name", json_str(name));
			json_set(cl->attrs, "proto", json_str(proto));
			json_set(cl->attrs, "port", port ? json_num(port) : json_null());
		}
		if (instance[0] && !json_get(cl->attrs, "instance"))
			json_set(cl->attrs, "instance", json_str(instance));
		if (f->src == SS_SSDP && !json_get(cl->attrs, "upnp_type"))
			json_set(cl->attrs, "upnp_type", json_str(f->type));
		if (f->extra[0] && !json_get(cl->attrs, "info"))
			json_set(cl->attrs, "info", json_str(f->extra));
		fmt_ip4(a, f->ip4);
		static const char *const kinds[SS_COUNT] = { "dnssd_srv", "ssdp_notify", "tcp_synack",
							     "nbns_server" };
		if (f->src == SS_DNSSD)
			ev_add(&cl->e, kinds[f->src], svc_w[f->src], &f->s,
			       "DNS-SD %s instance \"%s\" port %u", f->type, f->instance, f->port);
		else if (f->src == SS_SSDP)
			ev_add(&cl->e, kinds[f->src], svc_w[f->src], &f->s, "SSDP %s from %s", f->type, a);
		else if (f->src == SS_TCP)
			ev_add(&cl->e, kinds[f->src], svc_w[f->src], &f->s,
			       "SYN-ACK from %s port %u (listening)", a, f->port);
		else
			ev_add(&cl->e, kinds[f->src], svc_w[f->src], &f->s,
			       "NetBIOS file server name \"%s\" (%s)", f->instance, a);
	}
}

/* ----------------------------------------------------- 4. gateways --- */

struct macacc {
	uint8_t mac[6];
	uint64_t frames;
	uint32_t ips;
	struct seen s;
};

typedef VEC(struct macacc) macaccv;

static struct macacc *acc_get(macaccv *v, const uint8_t *mac)
{
	for (size_t i = 0; i < v->n; i++)
		if (!memcmp(v->v[i].mac, mac, 6))
			return &v->v[i];
	VEC_PUSH_ZERO(*v);
	memcpy(v->v[v->n - 1].mac, mac, 6);
	return &v->v[v->n - 1];
}

static struct claim *role_get(struct host *h, const char *role, const struct subnet *s)
{
	char key[160];
	snprintf(key, sizeof(key), "%s|%s", role, s ? s->id : "");
	struct claim *cl = claim_get(&h->roles, key);
	if (!json_get(cl->attrs, "role")) {
		json_set(cl->attrs, "role", json_str(role));
		json_set(cl->attrs, "subnet", s ? json_str(s->id) : json_null());
	}
	return cl;
}

static void infer_gateways(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[46], m[18];
	uint16_t vids[64];
	int nv = 0;
	for (size_t i = 0; i < c->sn.n; i++) {
		int have = 0;
		for (int k = 0; k < nv; k++)
			if (vids[k] == c->sn.v[i].vid)
				have = 1;
		if (!have && nv < 64)
			vids[nv++] = c->sn.v[i].vid;
	}
	for (size_t i = 0; i < o->ip4.n; i++) {
		int have = 0;
		for (int k = 0; k < nv; k++)
			if (vids[k] == o->ip4.v[i].vid)
				have = 1;
		if (!have && nv < 64)
			vids[nv++] = o->ip4.v[i].vid;
	}

	for (int k = 0; k < nv; k++) {
		uint16_t vid = vids[k];
		macaccv dst, src;
		dst.v = src.v = NULL;
		dst.n = dst.cap = src.n = src.cap = 0;
		uint64_t tdst = 0, tsrc = 0;
		for (size_t i = 0; i < o->ip4.n; i++) {
			const struct ip4info *f = &o->ip4.v[i];
			if (f->vid != vid || on_link(c, vid, f->ip) || ip4_is_special(f->ip) ||
			    (f->ip >> 16) == (169u << 8 | 254))
				continue;
			for (int r = 0; r < NM_MACREF; r++) {
				if (f->dst_mac[r].count) {
					struct macacc *x = acc_get(&dst, f->dst_mac[r].mac);
					x->frames += f->dst_mac[r].count;
					x->ips++;
					seen_merge(&x->s, &f->as_dst);
					tdst += f->dst_mac[r].count;
				}
				if (f->src_mac[r].count) {
					struct macacc *x = acc_get(&src, f->src_mac[r].mac);
					x->frames += f->src_mac[r].count;
					x->ips++;
					seen_merge(&x->s, &f->as_src);
					tsrc += f->src_mac[r].count;
				}
			}
		}
		const uint8_t *fwd_mac = NULL;
		double fwd_share = 0;
		for (int side = 0; side < 2; side++) {
			macaccv *v = side ? &src : &dst;
			uint64_t tot = side ? tsrc : tdst;
			for (size_t i = 0; i < v->n; i++) {
				struct macacc *x = &v->v[i];
				double share = tot ? (double)x->frames / (double)tot : 0;
				if (share < 0.5 || (side && x->ips < 3))
					continue;
				struct host *h = host_by_mac(c, x->mac);
				if (!h)
					continue;
				struct subnet *s = NULL;
				for (size_t q = 0; q < h->ip4.n && !s; q++) {
					uint32_t ip;
					if (parse_ip4(h->ip4.v[q].key, &ip) == 0)
						s = subnet_of(c, vid, ip);
				}
				if (!s)
					s = primary_subnet(c, vid);
				struct claim *cl = role_get(h, "gateway", s);
				struct seen sn = x->s;
				sn.count = x->frames > UINT32_MAX ? UINT32_MAX : (uint32_t)x->frames;
				if (!side)
					ev_add(&cl->e, "offlink_dst_mac", W_OFFLINK_MIN + W_OFFLINK_SPAN * share, &sn,
					       "%.0f%% of frames to %u off-subnet addresses go to this MAC",
					       share * 100, x->ips);
				else
					ev_add(&cl->e, "offlink_src_mac", W_OFFLINK_MIN + W_OFFLINK_SPAN * share, &sn,
					       "%.0f%% of frames from %u off-subnet addresses come from this MAC",
					       share * 100, x->ips);
				if (share > fwd_share && x->frames >= 10) {
					fwd_share = share;
					fwd_mac = h->mac;
				}
			}
		}
		/* DHCP option 3 */
		for (size_t i = 0; i < o->dhcps.n; i++) {
			const struct dhcp_server *d = &o->dhcps.v[i];
			if (d->vid != vid)
				continue;
			for (int r = 0; r < d->nrouters; r++) {
				uint32_t rip = d->routers[r];
				if (ip4_is_special(rip))
					continue;
				struct host *h = host_for_ip(c, vid, rip);
				struct subnet *s = subnet_of(c, vid, rip);
				struct claim *cl = role_get(h, "gateway", s ? s : primary_subnet(c, vid));
				struct seen sn = d->offer;
				seen_merge(&sn, &d->ack);
				fmt_ip4(a, rip);
				ev_add(&cl->e, "dhcp_router", W_DHCP_ROUTER, &sn, "DHCP option 3 router %s", a);
				if (fwd_mac && fwd_share >= 0.8 && (!h->has_mac || memcmp(h->mac, fwd_mac, 6))) {
					fmt_mac(m, fwd_mac);
					ev_penalty(&cl->e, "gateway_mac_mismatch", P_GW_MISMATCH, NULL,
						   "off-subnet traffic goes to %s, not to %s", m, a);
				}
			}
		}
		VEC_FREE(dst);
		VEC_FREE(src);
	}
	/* IPv6 routers */
	for (size_t i = 0; i < o->ra.n; i++) {
		const struct ra_fact *f = &o->ra.v[i];
		struct host *h = host_by_mac(c, f->src_mac);
		if (!h || !f->lifetime)
			continue;
		struct subnet *s = NULL;
		for (int k = 0; k < f->npfx && !s; k++)
			s = subnet6_of(c, f->vid, f->pfx[k].prefix);
		struct claim *cl = role_get(h, "gateway", s);
		fmt_ip6(a, f->src_ip);
		ev_add(&cl->e, "ra_router", W_RA_ROUTER, &f->s,
		       "IPv6 router advertisement from %s, router lifetime %u s", a, f->lifetime);
		for (int k = 0; k < f->nrdnss; k++) {
			char d6[46];
			fmt_ip6(d6, f->rdnss[k]);
			struct claim *dc = NULL;
			for (size_t q = 0; q < c->hosts.n && !dc; q++)
				if (claim_find(&c->hosts.v[q]->ip6, d6))
					dc = role_get(c->hosts.v[q], "dns_server", s);
			if (dc)
				ev_add(&dc->e, "ra_rdnss", W_RA_RDNSS, &f->s, "RA RDNSS option %s", d6);
		}
	}
}

/* ------------------------------------------------- 5. DHCP and DNS --- */

static void infer_servers(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[46], b[46];
	for (size_t i = 0; i < o->dhcps.n; i++) {
		const struct dhcp_server *d = &o->dhcps.v[i];
		struct host *h = NULL;
		if (!d->relay)
			h = host_by_mac(c, d->mac);
		if (!h)
			h = host_for_ip(c, d->vid, d->server_id);
		struct subnet *s = NULL;
		int plen = d->has_mask ? mask_to_plen(d->mask) : -1;
		uint32_t ref = d->pool_lo ? d->pool_lo : d->ip;
		if (plen > 0)
			s = subnet_of(c, d->vid, ref);
		if (!s)
			s = primary_subnet(c, d->vid);
		struct claim *cl = role_get(h, "dhcp_server", s);
		fmt_ip4(a, d->server_id);
		if (d->offer.count)
			ev_add(&cl->e, "dhcp_offer", W_DHCP_SERVER, &d->offer, "DHCPOFFER, server id %s", a);
		if (d->ack.count)
			ev_add(&cl->e, "dhcp_ack", W_DHCP_SERVER, &d->ack, "DHCPACK, server id %s", a);
		if (d->relay)
			ev_penalty(&cl->e, "dhcp_relayed", 0.8, NULL,
				   "replies were relayed (giaddr set): server is not on this link");
		/* configuration for the exporter */
		struct json *cfg = json_obj();
		if (d->has_mask) {
			fmt_ip4(b, d->mask);
			json_set(cfg, "netmask", json_str(b));
		}
		struct json *r = json_set(cfg, "routers", json_arr());
		for (int k = 0; k < d->nrouters; k++) {
			fmt_ip4(b, d->routers[k]);
			json_push(r, json_str(b));
		}
		r = json_set(cfg, "dns_servers", json_arr());
		for (int k = 0; k < d->ndns; k++) {
			fmt_ip4(b, d->dns[k]);
			json_push(r, json_str(b));
		}
		json_set(cfg, "domain", d->domain[0] ? json_str(d->domain) : json_null());
		json_set(cfg, "lease_time", d->lease ? json_num(d->lease) : json_null());
		if (d->pool_lo) {
			fmt_ip4(b, d->pool_lo);
			json_set(cfg, "addresses_seen_low", json_str(b));
			fmt_ip4(b, d->pool_hi);
			json_set(cfg, "addresses_seen_high", json_str(b));
		}
		json_set(cfg, "relayed", json_bool(d->relay));
		struct json *leases = json_set(cfg, "leases", json_arr());
		for (size_t k = 0; k < o->leases.n; k++) {
			const struct dhcp_lease *l = &o->leases.v[k];
			if (l->server_ip != d->server_id || l->vid != d->vid)
				continue;
			struct json *lo = json_push(leases, json_obj());
			fmt_mac(b, l->chaddr);
			json_set(lo, "mac", json_str(b));
			fmt_ip4(b, l->ip);
			json_set(lo, "address", json_str(b));
		}
		json_set(cl->attrs, "config", cfg);
		/* option 6 DNS servers */
		for (int k = 0; k < d->ndns; k++) {
			if (ip4_is_special(d->dns[k]))
				continue;
			struct host *dh = host_for_ip(c, d->vid, d->dns[k]);
			struct claim *dc = role_get(dh, "dns_server", s);
			fmt_ip4(b, d->dns[k]);
			struct seen sn = d->offer;
			seen_merge(&sn, &d->ack);
			ev_add(&dc->e, "dhcp_dns", W_DHCP_DNS, &sn, "DHCP option 6 DNS server %s", b);
		}
	}
	for (size_t i = 0; i < o->dnss.n; i++) {
		const struct dns_server *d = &o->dnss.v[i];
		struct host *h = NULL;
		if (d->v6) {
			fmt_ip6(a, d->ip6);
			for (size_t q = 0; q < c->hosts.n && !h; q++)
				if (claim_find(&c->hosts.v[q]->ip6, a))
					h = c->hosts.v[q];
			if (!h)
				continue;
		} else {
			if (ip4_is_special(d->ip))
				continue;
			fmt_ip4(a, d->ip);
			h = host_for_ip(c, d->vid, d->ip);
		}
		struct subnet *s = d->v6 ? NULL : subnet_of(c, d->vid, d->ip);
		if (!s)
			s = primary_subnet(c, d->vid);
		struct claim *cl = role_get(h, "dns_server", s);
		ev_add(&cl->e, "dns_response", W_DNS_RESPONSE, &d->responses,
		       "%u DNS responses from %s to %u client(s)", d->responses.count, a, d->clients);
	}
}

/* ------------------------------------------- 6. switches & routers --- */

static struct sw *sw_get(struct ctx *c, const char *key)
{
	for (size_t i = 0; i < c->sws.n; i++)
		if (!strcmp(c->sws.v[i].key, key))
			return &c->sws.v[i];
	VEC_PUSH_ZERO(c->sws);
	struct sw *s = &c->sws.v[c->sws.n - 1];
	snprintf(s->key, sizeof(s->key), "%s", key);
	evl_init(&s->e);
	snprintf(s->kind, sizeof(s->kind), "switch");
	return s;
}

static struct rtr *rtr_get(struct ctx *c, uint16_t vid, uint32_t rid)
{
	for (size_t i = 0; i < c->rtrs.n; i++)
		if (c->rtrs.v[i].rid == rid && c->rtrs.v[i].vid == vid)
			return &c->rtrs.v[i];
	VEC_PUSH_ZERO(c->rtrs);
	struct rtr *r = &c->rtrs.v[c->rtrs.n - 1];
	r->rid = rid;
	r->vid = vid;
	evl_init(&r->e);
	char a[16];
	fmt_ip4(a, rid);
	snprintf(r->id, sizeof(r->id), "router:%s", a);
	return r;
}

static int host_has_ipv4(const struct host *h)
{
	return h && h->ip4.n > 0;
}

static void infer_l2_and_routing(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[46], b[46], key[200];
	/* STP */
	for (size_t i = 0; i < o->stp.n; i++) {
		const struct stp_fact *f = &o->stp.v[i];
		fmt_mac(a, f->bridge_mac);
		snprintf(key, sizeof(key), "stp:%s", a);
		struct sw *s = sw_get(c, key);
		s->seen = 1;
		s->has_mac = 1;
		memcpy(s->mac, f->bridge_mac, 6);
		memcpy(s->src_mac, f->src_mac, 6);
		s->vid = f->vid;
		snprintf(s->bridge_id, sizeof(s->bridge_id), "%u/%s", f->bridge_prio, a);
		struct host *same = host_by_mac(c, f->bridge_mac);
		if (!host_has_ipv4(same))
			same = host_by_mac(c, f->src_mac);
		if (host_has_ipv4(same))
			s->same = same;
		fmt_mac(b, f->root_mac);
		if (f->s.count)
			ev_add(&s->e, "stp_bpdu", s->same ? W_STP_BPDU_HOST : W_STP_BPDU, &f->s,
			       "%s BPDU from bridge %u/%s, root %u/%s, cost %u",
			       f->version >= 2 ? "RSTP" : "STP", f->bridge_prio, a, f->root_prio, b,
			       f->root_cost);
		if (f->tcn.count)
			ev_add(&s->e, "stp_tcn", 0.5, &f->tcn, "topology change notification from %s", a);
	}
	/* roots that never speak themselves */
	size_t nstp = c->sws.n;
	for (size_t i = 0; i < o->stp.n; i++) {
		const struct stp_fact *f = &o->stp.v[i];
		if (!f->s.count || !memcmp(f->root_mac, f->bridge_mac, 6))
			continue;
		int spoke = 0;
		for (size_t k = 0; k < o->stp.n; k++)
			if (!memcmp(o->stp.v[k].bridge_mac, f->root_mac, 6))
				spoke = 1;
		if (spoke)
			continue;
		fmt_mac(a, f->root_mac);
		snprintf(key, sizeof(key), "stp:%s", a);
		struct sw *s = sw_get(c, key);
		s->has_mac = 1;
		memcpy(s->mac, f->root_mac, 6);
		s->vid = f->vid;
		snprintf(s->bridge_id, sizeof(s->bridge_id), "%u/%s", f->root_prio, a);
		fmt_mac(b, f->bridge_mac);
		ev_add(&s->e, "stp_root", W_STP_ROOT, &f->s,
		       "root bridge %u/%s announced by %s at path cost %u, never seen directly",
		       f->root_prio, a, b, f->root_cost);
	}
	(void)nstp;
	/* LLDP / CDP */
	for (size_t i = 0; i < o->lldp.n; i++) {
		const struct lldp_fact *f = &o->lldp.v[i];
		struct host *h = host_by_mac(c, f->src_mac);
		const char *proto = f->cdp ? "CDP" : "LLDP";
		if (f->caps & (CAPN_BRIDGE | CAPN_AP)) {
			/* merge with an STP bridge sending from the same MAC */
			struct sw *s = NULL;
			for (size_t k = 0; k < c->sws.n && !s; k++)
				if (c->sws.v[k].seen && (!memcmp(c->sws.v[k].src_mac, f->src_mac, 6) ||
							 !memcmp(c->sws.v[k].mac, f->src_mac, 6)))
					s = &c->sws.v[k];
			if (!s) {
				snprintf(key, sizeof(key), "%s:%s", f->cdp ? "cdp" : "lldp", f->chassis);
				s = sw_get(c, key);
				s->has_mac = 1;
				memcpy(s->mac, f->src_mac, 6);
				memcpy(s->src_mac, f->src_mac, 6);
			}
			s->seen = 1;
			s->vid = f->vid;
			if (f->caps & CAPN_AP)
				snprintf(s->kind, sizeof(s->kind), "access_point");
			if (f->sysname[0])
				snprintf(s->name, sizeof(s->name), "%s", f->sysname);
			if (f->sysdesc[0])
				snprintf(s->desc, sizeof(s->desc), "%s", f->sysdesc);
			if (f->platform[0])
				snprintf(s->platform, sizeof(s->platform), "%s", f->platform);
			if (f->has_mgmt4) {
				s->has_mgmt = 1;
				s->mgmt = f->mgmt4;
			}
			if (host_has_ipv4(h))
				s->same = h;
			ev_add(&s->e, f->cdp ? "cdp_device" : "lldp_chassis", W_LLDP_CHASSIS, &f->s,
			       "%s from chassis %s \"%s\" port %s, capabilities%s%s%s", proto, f->chassis,
			       f->sysname, f->port, (f->caps & CAPN_BRIDGE) ? " bridge" : "",
			       (f->caps & CAPN_ROUTER) ? " router" : "", (f->caps & CAPN_AP) ? " wlan-ap" : "");
		}
		if (h) {
			if (f->sysname[0] && !(f->caps & (CAPN_BRIDGE | CAPN_AP))) {
				char nm[128];
				norm_name(nm, sizeof(nm), f->sysname);
				struct claim *cl = claim_get(&h->names, nm);
				if (!json_get(cl->attrs, "name"))
					json_set(cl->attrs, "name", json_str(nm));
				struct json *srcs = json_get_arr(cl->attrs, "sources");
				if (!srcs)
					srcs = json_set(cl->attrs, "sources", json_arr());
				json_push(srcs, json_str(f->cdp ? "cdp" : "lldp"));
				ev_add(&cl->e, f->cdp ? "cdp_devid" : "lldp_sysname", W_LLDP_CHASSIS, &f->s,
				       "%s system name \"%s\"", proto, f->sysname);
			}
			if (f->caps & CAPN_ROUTER) {
				struct claim *cl = role_get(h, "router", NULL);
				ev_add(&cl->e, "lldp_router_cap", W_LLDP_ROUTER, &f->s,
				       "%s capabilities include router", proto);
			}
		}
	}
	/* OSPF */
	for (size_t i = 0; i < o->ospf.n; i++) {
		const struct ospf_fact *f = &o->ospf.v[i];
		struct host *h = host_by_mac(c, f->src_mac);
		fmt_ip4(a, f->router_id);
		fmt_ip4(b, f->area);
		if (h) {
			struct claim *cl = role_get(h, "router", NULL);
			ev_add(&cl->e, "ospf_hello", W_OSPF_HELLO, &f->s,
			       "OSPF hello, router id %s, area %s", a, b);
			struct json *cfg = json_get_obj(cl->attrs, "config");
			if (!cfg)
				cfg = json_set(cl->attrs, "config", json_obj());
			json_set(cfg, "router_id", json_str(a));
			struct json *os = json_set(cfg, "ospf", json_obj());
			json_set(os, "area", json_str(b));
			char mk[16];
			fmt_ip4(mk, f->mask);
			json_set(os, "netmask", json_str(mk));
			json_set(os, "hello_interval", json_num(f->hello));
			json_set(os, "dead_interval", json_num(f->dead));
			json_set(os, "priority", json_num(f->prio));
		}
		for (int k = 0; k < f->nnbr; k++) {
			int seen = 0;
			for (size_t q = 0; q < o->ospf.n; q++)
				if (o->ospf.v[q].router_id == f->nbr[k] && o->ospf.v[q].vid == f->vid)
					seen = 1;
			if (seen)
				continue;
			struct rtr *r = rtr_get(c, f->vid, f->nbr[k]);
			r->area = f->area;
			fmt_ip4(b, f->nbr[k]);
			ev_add(&r->e, "ospf_neighbor", W_OSPF_NEIGHBOR, &f->s,
			       "router id %s listed as neighbor in hellos from %s, never seen itself", b, a);
		}
	}
	/* RIP */
	for (size_t i = 0; i < o->rip.n; i++) {
		const struct rip_fact *f = &o->rip.v[i];
		struct host *h = host_by_mac(c, f->src_mac);
		if (!h)
			h = host_for_ip(c, f->vid, f->src_ip);
		fmt_ip4(a, f->src_ip);
		struct claim *cl = role_get(h, "router", NULL);
		ev_add(&cl->e, "rip_response", W_RIP_RESPONSE, &f->s,
		       "RIPv%u response from %s with %d route(s)", f->version, a, f->nrte);
		struct json *cfg = json_get_obj(cl->attrs, "config");
		if (!cfg)
			cfg = json_set(cl->attrs, "config", json_obj());
		struct json *rp = json_set(cfg, "rip", json_obj());
		json_set(rp, "version", json_num(f->version));
		struct json *routes = json_set(rp, "routes", json_arr());
		for (int k = 0; k < f->nrte; k++) {
			int plen = f->rte[k].mask ? mask_to_plen(f->rte[k].mask) : -1;
			if (plen < 0)
				continue;
			fmt_ip4(b, f->rte[k].addr & plen_to_mask(plen));
			struct json *ro = json_push(routes, json_obj());
			json_set(ro, "prefix", json_strf("%s/%d", b, plen));
			json_set(ro, "metric", json_num(f->rte[k].metric));
		}
	}
	/* VRRP */
	for (size_t i = 0; i < o->vrrp.n; i++) {
		const struct vrrp_fact *f = &o->vrrp.v[i];
		struct vrrpg *g = NULL;
		for (size_t k = 0; k < c->vrrps.n; k++)
			if (c->vrrps.v[k].vid == f->vid && c->vrrps.v[k].vrid == f->vrid)
				g = &c->vrrps.v[k];
		if (!g) {
			VEC_PUSH_ZERO(c->vrrps);
			g = &c->vrrps.v[c->vrrps.n - 1];
			g->vid = f->vid;
			g->vrid = f->vrid;
			evl_init(&g->e);
			g->members = json_arr();
			if (f->vid)
				snprintf(g->id, sizeof(g->id), "vrrp:vlan%u:%u", f->vid, f->vrid);
			else
				snprintf(g->id, sizeof(g->id), "vrrp:%u", f->vrid);
		}
		for (int k = 0; k < f->nip; k++) {
			int have = 0;
			for (int q = 0; q < g->nvip; q++)
				if (g->vip[q] == f->vip[k])
					have = 1;
			if (!have && g->nvip < 8)
				g->vip[g->nvip++] = f->vip[k];
		}
		fmt_ip4(a, f->src_ip);
		ev_add(&g->e, "vrrp_advert", W_VRRP_ADVERT, &f->s, "VRRPv%u advertisement VRID %u from %s, priority %u",
		       f->version, f->vrid, a, f->prio);
		/* the advertisement comes from the virtual MAC: the router is the
		 * owner of the source address */
		struct host *h = on_link(c, f->vid, f->src_ip) ? host_by_ip(c, f->vid, f->src_ip) : NULL;
		if (h && h->is_virtual)
			h = NULL;
		if (!h) {
			h = host_by_mac(c, f->src_mac);
			if (h && h->is_virtual)
				h = NULL;
		}
		if (!h)
			h = host_for_ip(c, f->vid, f->src_ip);
		host_id(h);
		struct claim *cl = role_get(h, "router", NULL);
		ev_add(&cl->e, "vrrp_advert", W_VRRP_ADVERT * 0.75, &f->s,
		       "sends VRRP advertisements for VRID %u", f->vrid);
		struct json *mo = json_push(g->members, json_obj());
		json_set(mo, "host", json_str(h->id));
		json_set(mo, "address", json_str(a));
		json_set(mo, "priority", json_num(f->prio));
		char t[32];
		fmt_ts(t, f->s.last);
		json_set(mo, "last_advert", json_str(t));
		json_set(mo, "_last", json_num(f->s.last));
	}
	/* VRRP master: most recent advertiser (a backup only speaks after a
	 * failover); the virtual address is the gateway the hosts use */
	for (size_t k = 0; k < c->vrrps.n; k++) {
		struct vrrpg *g = &c->vrrps.v[k];
		double best = -1;
		size_t bi = 0;
		for (size_t q = 0; q < json_len(g->members); q++) {
			double l = json_get_num(json_at(g->members, q), "_last", 0);
			if (l > best) {
				best = l;
				bi = q;
			}
		}
		for (size_t q = 0; q < json_len(g->members); q++) {
			struct json *mo = json_at(g->members, q);
			json_set(mo, "state", json_str(q == bi ? "master" : "backup"));
			json_remove(mo, "_last");
		}
		for (int q = 0; q < g->nvip; q++) {
			struct host *vh = host_for_ip(c, g->vid, g->vip[q]);
			fmt_ip4(a, g->vip[q]);
			struct subnet *s = subnet_of(c, g->vid, g->vip[q]);
			int is_gw = 0;
			for (size_t r = 0; r < vh->roles.n; r++)
				if (!strcmp(json_get_str(vh->roles.v[r].attrs, "role"), "gateway"))
					is_gw = 1;
			if (is_gw) {
				struct claim *cl = role_get(vh, "gateway", s);
				ev_add(&cl->e, "vrrp_vip", W_VRRP_GW, NULL,
				       "%s is the virtual address of VRRP group %u", a, g->vrid);
			}
		}
	}
}

/* ------------------------------------------------------------ 7. OS --- */

static int ttl_init(int ttl)
{
	return ttl <= 32 ? 32 : ttl <= 64 ? 64 : ttl <= 128 ? 128 : 255;
}

static const char *os_from_tcp(int ttl, const char *sig, int win, double *w)
{
	int ti = ttl_init(ttl);
	(void)win;
	if (ti == 64 && !strcmp(sig, "M,S,T,N,W")) {
		*w = 0.35;
		return "Linux";
	}
	if (ti == 64 && (!strcmp(sig, "M,N,N,S,N,W") || !strcmp(sig, "M,S,N,W"))) {
		*w = 0.3;
		return "Linux";
	}
	if (ti == 64 && !strncmp(sig, "M,N,W,N,N,T,S", 13)) {
		*w = 0.35;
		return "macOS/iOS";
	}
	if (ti == 64 && !strcmp(sig, "M,N,W,S,T")) {
		*w = 0.3;
		return "FreeBSD";
	}
	if (ti == 128 && (!strcmp(sig, "M,N,W,N,N,S") || !strcmp(sig, "M,N,W,S,T"))) {
		*w = 0.35;
		return "Windows";
	}
	if (ti == 128) {
		*w = 0.2;
		return "Windows";
	}
	if (ti == 255) {
		*w = 0.15;
		return "network device";
	}
	if (ti == 64) {
		*w = 0.12;
		return "Unix-like";
	}
	*w = 0;
	return NULL;
}

static void os_add(struct host *h, const char *os, const char *kind, double w,
		   const struct seen *s, const char *detail)
{
	struct claim *cl = claim_get(&h->os, os);
	ev_add(&cl->e, kind, w, s, "%s", detail);
}

static void infer_os(struct ctx *c)
{
	const struct obs *o = c->o;
	char a[46], det[256];
	for (size_t i = 0; i < o->fps.n; i++) {
		const struct fp_fact *f = &o->fps.v[i];
		if (f->v6)
			continue;
		if (!on_link(c, f->vid, f->ip4))
			continue;
		struct host *h = host_by_ip(c, f->vid, f->ip4);
		if (!h)
			continue;
		double w;
		const char *os = os_from_tcp(f->ttl, f->optsig, f->win, &w);
		if (!os)
			continue;
		if (f->synack)
			w *= 0.7;
		fmt_ip4(a, f->ip4);
		snprintf(det, sizeof(det), "TCP %s from %s: TTL %u (initial %d), window %u, MSS %u, options %s",
			 f->synack ? "SYN-ACK" : "SYN", a, f->ttl, ttl_init(f->ttl), f->win, f->mss,
			 f->optsig[0] ? f->optsig : "none");
		os_add(h, os, f->synack ? "tcp_synack_fp" : "tcp_syn_fp", w, &f->s, det);
	}
	for (size_t i = 0; i < c->hosts.n; i++) {
		struct host *h = c->hosts.v[i];
		if (h->remote)
			continue;
		if (h->st && h->st->dhcp_vendor[0]) {
			const char *v = h->st->dhcp_vendor, *os = NULL;
			double w = 0;
			if (!strncmp(v, "MSFT", 4)) {
				os = "Windows";
				w = 0.35;
			} else if (!strncmp(v, "android-dhcp", 12)) {
				os = "Android";
				w = 0.45;
			} else if (!strncmp(v, "udhcp", 5)) {
				os = "Linux";
				w = 0.3;
			} else if (!strncmp(v, "dhcpcd", 6)) {
				os = "Linux";
				w = 0.2;
			}
			if (os) {
				snprintf(det, sizeof(det), "DHCP option 60 vendor class \"%s\"", v);
				os_add(h, os, "dhcp_vendor", w, &h->st->dhcp_client, det);
			}
		}
		for (size_t k = 0; k < h->ip4.n; k++) {
			uint32_t ip;
			if (parse_ip4(h->ip4.v[k].key, &ip) != 0)
				continue;
			const struct ip4info *f =
				obs_ip4_find(o, (uint16_t)json_get_num(h->ip4.v[k].attrs, "_vid", 0), ip);
			if (!f || !f->ttl_max || f->ttl_max == 1 || f->ttl_max == 255)
				continue; /* TTL 1 and 255 are protocol-mandated (OSPF, VRRP, mDNS...) */
			int ti = ttl_init(f->ttl_max);
			const char *os = ti == 128 ? "Windows" : ti == 64 ? "Unix-like" : NULL;
			if (!os)
				continue;
			snprintf(det, sizeof(det), "highest IPv4 TTL from %s is %u (initial %d)", h->ip4.v[k].key,
				 f->ttl_max, ti);
			os_add(h, os, "ip_ttl", ti == 128 ? 0.15 : 0.1, &f->as_src, det);
		}
		/* "Unix-like" is implied by any more specific Unix */
		struct claim *ux = claim_find(&h->os, "Unix-like");
		if (ux) {
			const char *specific[] = { "Linux", "macOS/iOS", "FreeBSD", "Android" };
			for (size_t q = 0; q < ARRAY_LEN(specific); q++) {
				struct claim *sp = claim_find(&h->os, specific[q]);
				if (sp)
					evl_merge(&sp->e, &ux->e);
			}
		}
	}
}

/* ------------------------------------------------------- 8. output --- */

static int claim_cmp(const void *a, const void *b)
{
	const struct claim *x = a, *y = b;
	double cx = evl_conf(&x->e), cy = evl_conf(&y->e);
	if (cx != cy)
		return cx > cy ? -1 : 1;
	return strcmp(x->key, y->key);
}

static struct json *claim_obj(const struct claim *cl, const char *keyname)
{
	struct json *o = json_obj();
	if (keyname)
		json_set(o, keyname, json_str(cl->key));
	for (size_t i = 0; i < cl->attrs->len; i++) {
		const char *k = cl->attrs->u.members[i].key;
		if (k[0] == '_')
			continue;
		json_set(o, k, json_clone(cl->attrs->u.members[i].val));
	}
	json_set(o, "confidence", json_num(evl_conf(&cl->e)));
	json_set(o, "evidence", evl_json(&cl->e));
	return o;
}

static int host_rank(const struct host *h)
{
	int r = 0;
	for (size_t i = 0; i < h->roles.n; i++) {
		const char *role = json_get_str(h->roles.v[i].attrs, "role");
		if (!strcmp(role, "gateway"))
			r += 8;
		else if (!strcmp(role, "router"))
			r += 4;
		else
			r += 2;
	}
	return r;
}

static uint32_t host_first_ip(const struct host *h)
{
	uint32_t best = 0xffffffffu;
	for (size_t i = 0; i < h->ip4.n; i++) {
		uint32_t ip;
		if (parse_ip4(h->ip4.v[i].key, &ip) == 0 && ip < best)
			best = ip;
	}
	return best;
}

static int host_cmp(const void *a, const void *b)
{
	const struct host *x = *(struct host *const *)a, *y = *(struct host *const *)b;
	if (x->remote != y->remote)
		return x->remote - y->remote;
	int rx = host_rank(x), ry = host_rank(y);
	if (rx != ry)
		return ry - rx;
	uint32_t ix = host_first_ip(x), iy = host_first_ip(y);
	if (ix != iy)
		return ix < iy ? -1 : 1;
	return strcmp(x->id, y->id);
}

static double host_conf(const struct host *h)
{
	double cf = evl_conf(&h->exist);
	/* hosts known only by address: as sure as the best claim about them */
	if (!h->has_mac) {
		for (size_t i = 0; i < h->roles.n; i++) {
			double r = evl_conf(&h->roles.v[i].e);
			if (r > cf)
				cf = r;
		}
		for (size_t i = 0; i < h->ip4.n; i++) {
			double r = evl_conf(&h->ip4.v[i].e);
			if (r > cf)
				cf = r;
		}
	}
	return cf;
}

static void emit_host(struct ctx *c, struct json *ents, struct host *h)
{
	char m[18];
	struct json *e = json_push(ents, json_obj());
	json_set(e, "id", json_str(h->id));
	json_set(e, "type", json_str("host"));
	double cf = host_conf(h);
	json_set(e, "confidence", json_num(cf));
	struct evl ex;
	evl_init(&ex);
	evl_merge(&ex, &h->exist);
	if (!h->has_mac && !ex.v.n)
		ev_add(&ex, "referenced", cf > 0.01 ? cf : 0.01, NULL,
		       "only known by address, from other hosts' configuration or traffic");
	json_set(e, "evidence", evl_json(&ex));
	evl_free(&ex);
	if (h->has_mac) {
		fmt_mac(m, h->mac);
		json_set(e, "mac", json_str(m));
	} else {
		json_set(e, "mac", json_null());
	}
	json_set(e, "location", json_str(h->remote ? "remote" : "local"));
	json_set(e, "virtual", json_bool(h->is_virtual));
	struct json *vl = json_set(e, "vlans", json_arr());
	if (h->st) {
		if (h->st->untagged || !h->st->nvid)
			json_push(vl, json_null());
		for (int i = 0; i < h->st->nvid; i++)
			json_push(vl, json_num(h->st->vid[i]));
	} else {
		json_push(vl, h->vid ? json_num(h->vid) : json_null());
	}
	if (!h->remote) {
		char seg[32];
		uint16_t v = host_vid(h);
		if (v)
			snprintf(seg, sizeof(seg), "segment:vlan%u", v);
		else
			snprintf(seg, sizeof(seg), "segment:untagged");
		link_add(c, h->id, seg, "attached_to", cf, NULL);
	}

	struct json *addrs = json_set(e, "addresses", json_arr());
	if (!h->has_mac) {
		/* the address that identifies a host known only by reference: as
		 * sure as the best thing said about the host */
		double w = 0;
		for (size_t i = 0; i < h->roles.n; i++)
			w = fmax(w, evl_conf(&h->roles.v[i].e));
		for (size_t i = 0; i < h->services.n; i++)
			w = fmax(w, evl_conf(&h->services.v[i].e));
		for (size_t i = 0; i < h->names.n; i++)
			w = fmax(w, evl_conf(&h->names.v[i].e));
		for (size_t i = 0; i < h->ip4.n; i++)
			if (!h->ip4.v[i].e.v.n)
				ev_add(&h->ip4.v[i].e, "referenced", w > 0 ? w : 0.3, NULL,
				       "address by which other hosts' configuration or traffic refers to this host");
	}
	nm_qsort(h->ip4.v, h->ip4.n, sizeof(struct claim), claim_cmp);
	for (size_t i = 0; i < h->ip4.n; i++) {
		struct claim *cl = &h->ip4.v[i];
		struct json *ao = claim_obj(cl, "address");
		json_set(ao, "family", json_str("ipv4"));
		uint32_t ip;
		struct subnet *s = NULL;
		if (parse_ip4(cl->key, &ip) == 0)
			s = subnet_of(c, (uint16_t)json_get_num(cl->attrs, "_vid", 0), ip);
		json_set(ao, "subnet", s ? json_str(s->id) : json_null());
		json_push(addrs, ao);
		if (s && !h->remote) {
			link_add(c, h->id, s->id, "member_of", evl_conf(&cl->e), NULL);
			s->members++;
		}
	}
	nm_qsort(h->ip6.v, h->ip6.n, sizeof(struct claim), claim_cmp);
	for (size_t i = 0; i < h->ip6.n; i++) {
		struct json *ao = claim_obj(&h->ip6.v[i], "address");
		json_set(ao, "family", json_str("ipv6"));
		json_push(addrs, ao);
	}
	struct json *names = json_set(e, "names", json_arr());
	nm_qsort(h->names.v, h->names.n, sizeof(struct claim), claim_cmp);
	for (size_t i = 0; i < h->names.n; i++) {
		struct json *no = claim_obj(&h->names.v[i], NULL);
		json_push(names, no);
	}
	struct json *roles = json_set(e, "roles", json_arr());
	nm_qsort(h->roles.v, h->roles.n, sizeof(struct claim), claim_cmp);
	for (size_t i = 0; i < h->roles.n; i++) {
		struct claim *cl = &h->roles.v[i];
		json_push(roles, claim_obj(cl, NULL));
		const char *role = json_get_str(cl->attrs, "role");
		const char *sid = json_get_str(cl->attrs, "subnet");
		if (!strcmp(role, "gateway") && sid)
			link_add(c, h->id, sid, "gateway_of", evl_conf(&cl->e), evl_json(&cl->e));
	}
	struct json *svcs = json_set(e, "services", json_arr());
	nm_qsort(h->services.v, h->services.n, sizeof(struct claim), claim_cmp);
	for (size_t i = 0; i < h->services.n; i++)
		json_push(svcs, claim_obj(&h->services.v[i], NULL));
	if (h->addressing.n) {
		nm_qsort(h->addressing.v, h->addressing.n, sizeof(struct claim), claim_cmp);
		json_set(e, "addressing", claim_obj(&h->addressing.v[0], "method"));
	} else {
		json_set(e, "addressing", json_null());
	}
	if (h->os.n) {
		nm_qsort(h->os.v, h->os.n, sizeof(struct claim), claim_cmp);
		struct json *os = claim_obj(&h->os.v[0], "guess");
		struct json *alt = json_set(os, "alternatives", json_arr());
		for (size_t i = 1; i < h->os.n; i++) {
			struct json *ao = json_push(alt, json_obj());
			json_set(ao, "guess", json_str(h->os.v[i].key));
			json_set(ao, "confidence", json_num(evl_conf(&h->os.v[i].e)));
		}
		json_set(e, "os", os);
	} else {
		json_set(e, "os", json_null());
	}
	if (h->st && (h->st->dhcp_vendor[0] || h->st->nprl)) {
		struct json *fp = json_set(e, "dhcp_fingerprint", json_obj());
		json_set(fp, "vendor_class", h->st->dhcp_vendor[0] ? json_str(h->st->dhcp_vendor) : json_null());
		struct json *prl = json_set(fp, "parameter_request_list", json_arr());
		for (int i = 0; i < h->st->nprl; i++)
			json_push(prl, json_num(h->st->prl[i]));
	}
}

int nm_random_salt(char out[33])
{
	uint8_t r[16];
	size_t got = 0;
	while (got < sizeof(r)) {
		ssize_t n = getrandom(r + got, sizeof(r) - got, 0);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			nm_perr("getrandom");
			return -1;
		}
		got += (size_t)n;
	}
	for (int i = 0; i < 16; i++)
		snprintf(out + 2 * i, 3, "%02x", r[i]);
	return 0;
}

struct json *nm_infer(const struct obs *o, const char *salt_hex)
{
	struct ctx c;
	memset(&c, 0, sizeof(c));
	c.o = o;
	c.links = json_arr();
	c.notes = json_arr();

	infer_subnets(&c);
	infer_hosts(&c);
	infer_names_services(&c);
	infer_gateways(&c);
	infer_servers(&c);
	infer_l2_and_routing(&c);
	infer_os(&c);
	for (size_t i = 0; i < c.hosts.n; i++)
		host_id(c.hosts.v[i]);

	struct json *m = json_obj();
	json_set(m, "format", json_str(NM_MODEL_FORMAT));
	json_set(m, "version", json_num(NM_MODEL_VERSION));
	json_set(m, "generator", json_str("netmirror " NM_VERSION));
	char salt[33];
	if (salt_hex)
		snprintf(salt, sizeof(salt), "%s", salt_hex);
	else if (nm_random_salt(salt) != 0)
		snprintf(salt, sizeof(salt), "00000000000000000000000000000000");
	json_set(m, "redaction_salt", json_str(salt));

	/* capture summary */
	struct json *cap = json_set(m, "capture", json_obj());
	struct json *files = json_set(cap, "files", json_arr());
	for (int i = 0; i < o->nfiles; i++) {
		const char *base = strrchr(o->files[i], '/');
		json_push(files, json_str(base ? base + 1 : o->files[i]));
	}
	json_set(cap, "packets", json_num((double)o->frames));
	json_set(cap, "bytes", json_num((double)o->bytes));
	char t[32];
	if (o->frames) {
		fmt_ts(t, o->first_ts);
		json_set(cap, "start", json_str(t));
		fmt_ts(t, o->last_ts);
		json_set(cap, "end", json_str(t));
	} else {
		json_set(cap, "start", json_null());
		json_set(cap, "end", json_null());
	}
	json_set(cap, "duration_s", json_num(round((o->last_ts - o->first_ts) * 1000) / 1000));
	struct json *lts = json_set(cap, "linktypes", json_arr());
	for (int i = 0; i < o->nlinktypes; i++)
		json_push(lts, json_num(o->linktypes[i]));
	struct json *dec = json_set(cap, "decoded", json_obj());
	struct json *mal = json_set(cap, "malformed", json_obj());
	for (int i = 0; i < P_COUNT; i++) {
		if (o->decoded[i])
			json_set(dec, proto_str[i], json_num((double)o->decoded[i]));
		if (o->malformed[i])
			json_set(mal, proto_str[i], json_num((double)o->malformed[i]));
	}
	json_set(cap, "facts_dropped", json_num((double)o->dropped_facts));

	/* observer: the station involved in the most unicast frames */
	struct host *obs_h = NULL;
	uint64_t best = 0;
	for (size_t i = 0; i < c.hosts.n; i++) {
		struct host *h = c.hosts.v[i];
		if (!h->st)
			continue;
		uint64_t v = h->st->tx_unicast + h->st->rx_unicast + h->st->outgoing * 4;
		if (v > best) {
			best = v;
			obs_h = h;
		}
	}
	struct json *ob = json_set(m, "observer", json_obj());
	if (obs_h && o->unicast_frames) {
		double share = (double)(obs_h->st->tx_unicast + obs_h->st->rx_unicast) /
			       (double)o->unicast_frames;
		if (share > 1)
			share = 1;
		json_set(ob, "host", json_str(obs_h->id));
		struct evl e;
		evl_init(&e);
		if (obs_h->st->outgoing) {
			struct seen sn = { (uint32_t)obs_h->st->outgoing, o->first_ts, o->last_ts };
			ev_add(&e, "outgoing", 0.95, &sn, "frames marked outgoing by the capture interface");
		}
		struct seen sn = { 1, o->first_ts, o->last_ts };
		ev_add(&e, "unicast_share", 0.3 + 0.6 * share, &sn,
		       "involved in %.0f%% of %llu unicast frames", share * 100,
		       (unsigned long long)o->unicast_frames);
		json_set(ob, "confidence", json_num(evl_conf(&e)));
		json_set(ob, "evidence", evl_json(&e));
		evl_free(&e);
		const char *vis = share >= 0.9 ? "switched" : "mirrored";
		json_set(ob, "visibility", json_str(vis));
		if (!strcmp(vis, "switched"))
			json_push(c.notes, json_str("The observer is on a switched port: only broadcast, "
						    "multicast and its own unicast traffic are visible. "
						    "Unicast between other hosts was not observed."));
		else
			json_push(c.notes, json_str("Unicast traffic between other hosts is visible "
						    "(hub, mirror port or Wi-Fi broadcast domain)."));
	} else {
		json_set(ob, "host", json_null());
		json_set(ob, "confidence", json_num(0));
		json_set(ob, "visibility", json_str("unknown"));
	}

	struct json *ents = json_set(m, "entities", json_arr());
	/* subnets */
	for (size_t i = 0; i < c.sn.n; i++) {
		struct subnet *s = &c.sn.v[i];
		if (s->dropped)
			continue;
		struct json *e = json_push(ents, json_obj());
		json_set(e, "id", json_str(s->id));
		json_set(e, "type", json_str("subnet"));
		json_set(e, "confidence", json_num(evl_conf(&s->e)));
		json_set(e, "evidence", evl_json(&s->e));
		json_set(e, "cidr", json_str(s->cidr));
		json_set(e, "family", json_str(s->v6 ? "ipv6" : "ipv4"));
		json_set(e, "vlan", s->vid ? json_num(s->vid) : json_null());
		json_set(e, "location", json_str(s->remote ? "remote" : "local"));
		char seg[32];
		if (s->vid)
			snprintf(seg, sizeof(seg), "segment:vlan%u", s->vid);
		else
			snprintf(seg, sizeof(seg), "segment:untagged");
		json_set(e, "segment", s->remote ? json_null() : json_str(seg));
	}
	/* segments and VLANs */
	int untagged = 0;
	for (size_t i = 0; i < o->st.n; i++)
		if (o->st.v[i].untagged)
			untagged = 1;
	if (untagged || !o->vlans.n) {
		struct json *e = json_push(ents, json_obj());
		json_set(e, "id", json_str("segment:untagged"));
		json_set(e, "type", json_str("segment"));
		struct evl ev;
		evl_init(&ev);
		struct seen sn = { (uint32_t)(o->frames > UINT32_MAX ? UINT32_MAX : o->frames), o->first_ts,
				   o->last_ts };
		ev_add(&ev, "untagged_frames", 0.95, &sn, "untagged frames on the capture interface");
		json_set(e, "confidence", json_num(evl_conf(&ev)));
		json_set(e, "evidence", evl_json(&ev));
		evl_free(&ev);
		json_set(e, "vlan", json_null());
	}
	for (size_t i = 0; i < o->vlans.n; i++) {
		const struct vlan_fact *v = &o->vlans.v[i];
		struct evl ev;
		evl_init(&ev);
		ev_add(&ev, "dot1q_tag", W_DOT1Q, &v->s, "%u frames tagged with 802.1Q VLAN %u",
		       v->s.count, v->vid);
		struct json *e = json_push(ents, json_obj());
		json_set(e, "id", json_strf("vlan:%u", v->vid));
		json_set(e, "type", json_str("vlan"));
		json_set(e, "confidence", json_num(evl_conf(&ev)));
		json_set(e, "evidence", evl_json(&ev));
		json_set(e, "vid", json_num(v->vid));
		e = json_push(ents, json_obj());
		json_set(e, "id", json_strf("segment:vlan%u", v->vid));
		json_set(e, "type", json_str("segment"));
		json_set(e, "confidence", json_num(evl_conf(&ev)));
		json_set(e, "evidence", evl_json(&ev));
		json_set(e, "vlan", json_num(v->vid));
		link_add(&c, json_get_str(e, "id"), json_get_str(json_at(ents, json_len(ents) - 2), "id"),
			 "in_vlan", evl_conf(&ev), NULL);
		evl_free(&ev);
	}
	/* hosts */
	nm_qsort(c.hosts.v, c.hosts.n, sizeof(struct host *), host_cmp);
	for (size_t i = 0; i < c.hosts.n; i++)
		emit_host(&c, ents, c.hosts.v[i]);
	/* gateway per subnet (best gateway role) */
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *e = json_at(ents, i);
		if (strcmp(json_get_str(e, "type"), "subnet"))
			continue;
		const char *sid = json_get_str(e, "id");
		const char *gw = NULL;
		double gc = 0;
		for (size_t k = 0; k < json_len(c.links); k++) {
			struct json *l = json_at(c.links, k);
			if (!strcmp(json_get_str(l, "kind"), "gateway_of") &&
			    !strcmp(json_get_str(l, "to"), sid) && json_get_num(l, "confidence", 0) > gc) {
				gc = json_get_num(l, "confidence", 0);
				gw = json_get_str(l, "from");
			}
		}
		json_set(e, "gateway", gw ? json_str(gw) : json_null());
	}
	/* switches */
	for (size_t i = 0; i < c.sws.n; i++) {
		struct sw *s = &c.sws.v[i];
		snprintf(s->id, sizeof(s->id), "switch:%s", s->key);
		struct json *e = json_push(ents, json_obj());
		json_set(e, "id", json_str(s->id));
		json_set(e, "type", json_str("switch"));
		double cf = evl_conf(&s->e);
		json_set(e, "confidence", json_num(cf));
		json_set(e, "evidence", evl_json(&s->e));
		json_set(e, "seen", json_bool(s->seen));
		json_set(e, "kind", json_str(s->kind));
		json_set(e, "name", s->name[0] ? json_str(s->name) : json_null());
		json_set(e, "description", s->desc[0] ? json_str(s->desc) : json_null());
		json_set(e, "platform", s->platform[0] ? json_str(s->platform) : json_null());
		json_set(e, "bridge_id", s->bridge_id[0] ? json_str(s->bridge_id) : json_null());
		char sm[18];
		if (s->has_mac) {
			fmt_mac(sm, s->mac);
			json_set(e, "mac", json_str(sm));
		} else {
			json_set(e, "mac", json_null());
		}
		if (s->has_mgmt) {
			fmt_ip4(sm, s->mgmt);
			json_set(e, "management_address", json_str(sm));
		} else {
			json_set(e, "management_address", json_null());
		}
		json_set(e, "same_device_as", s->same ? json_str(s->same->id) : json_null());
		char seg[32];
		if (s->vid)
			snprintf(seg, sizeof(seg), "segment:vlan%u", s->vid);
		else
			snprintf(seg, sizeof(seg), "segment:untagged");
		link_add(&c, s->id, seg, "bridges", cf, NULL);
		if (s->same)
			link_add(&c, s->id, s->same->id, "same_device", cf, NULL);
	}
	/* routers known only from others' announcements */
	for (size_t i = 0; i < c.rtrs.n; i++) {
		struct rtr *r = &c.rtrs.v[i];
		struct json *e = json_push(ents, json_obj());
		json_set(e, "id", json_str(r->id));
		json_set(e, "type", json_str("router"));
		json_set(e, "confidence", json_num(evl_conf(&r->e)));
		json_set(e, "evidence", evl_json(&r->e));
		json_set(e, "seen", json_bool(0));
		char a[16];
		fmt_ip4(a, r->rid);
		json_set(e, "router_id", json_str(a));
		struct json *pr = json_set(e, "protocols", json_arr());
		json_push(pr, json_str("ospf"));
		fmt_ip4(a, r->area);
		json_set(e, "ospf_area", json_str(a));
	}
	/* VRRP groups */
	for (size_t i = 0; i < c.vrrps.n; i++) {
		struct vrrpg *g = &c.vrrps.v[i];
		struct json *e = json_push(ents, json_obj());
		json_set(e, "id", json_str(g->id));
		json_set(e, "type", json_str("vrrp_group"));
		json_set(e, "confidence", json_num(evl_conf(&g->e)));
		json_set(e, "evidence", evl_json(&g->e));
		json_set(e, "vrid", json_num(g->vrid));
		json_set(e, "vlan", g->vid ? json_num(g->vid) : json_null());
		struct json *va = json_set(e, "virtual_addresses", json_arr());
		for (int k = 0; k < g->nvip; k++) {
			char a[16];
			fmt_ip4(a, g->vip[k]);
			json_push(va, json_str(a));
		}
		json_set(e, "members", g->members);
		g->members = NULL;
	}
	json_set(m, "links", c.links);
	json_set(m, "notes", c.notes);

	/* cleanup */
	for (size_t i = 0; i < c.sn.n; i++)
		evl_free(&c.sn.v[i].e);
	VEC_FREE(c.sn);
	for (size_t i = 0; i < c.hosts.n; i++)
		host_free(c.hosts.v[i]);
	VEC_FREE(c.hosts);
	for (size_t i = 0; i < c.sws.n; i++)
		evl_free(&c.sws.v[i].e);
	VEC_FREE(c.sws);
	for (size_t i = 0; i < c.rtrs.n; i++)
		evl_free(&c.rtrs.v[i].e);
	VEC_FREE(c.rtrs);
	for (size_t i = 0; i < c.vrrps.n; i++) {
		evl_free(&c.vrrps.v[i].e);
		json_free(c.vrrps.v[i].members);
	}
	VEC_FREE(c.vrrps);
	return m;
}
