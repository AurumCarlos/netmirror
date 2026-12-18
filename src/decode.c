/* Frame decoder: walks a captured frame through the dissectors and records
 * what it finds in the observation tables. */
#include "decode.h"

#include "dissect/dissect.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct fctx {
	struct obs *o;
	double ts;
	uint16_t vid;
	int has_mac;
	uint8_t src[6], dst[6];
	int bcast, mcast;
	int outgoing;
	/* IP layer */
	int v6;
	uint32_t sip, dip;
	uint8_t sip6[16], dip6[16];
	uint8_t ttl;
	int df;
};

static const uint8_t BCAST[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

#define OK(o, p) ((o)->decoded[p]++)
#define BAD(o, p) ((o)->malformed[p]++)

static void copy_str(char *dst, size_t dsz, const char *src)
{
	snprintf(dst, dsz, "%s", src);
}

/* ------------------------------------------------------------- names --- */

static void add_name(struct fctx *c, int src, const char *name, int has_mac, const uint8_t *mac,
		     int has_ip4, uint32_t ip4, int has_ip6, const uint8_t *ip6, uint8_t nbsfx)
{
	char key[512], m[18] = "", a[46] = "";
	if (!name[0])
		return;
	if (has_mac)
		fmt_mac(m, mac);
	if (has_ip4)
		fmt_ip4(a, ip4);
	else if (has_ip6)
		fmt_ip6(a, ip6);
	snprintf(key, sizeof(key), "name|%u|%d|%s|%s|%s|%u", c->vid, src, name, m, a, nbsfx);
	struct name_fact *f;
	int cr;
	FACT_GET(c->o, c->o->names, key, f, cr);
	if (!f)
		return;
	if (cr) {
		f->vid = c->vid;
		f->src = src;
		copy_str(f->name, sizeof(f->name), name);
		f->has_mac = has_mac;
		if (has_mac)
			memcpy(f->mac, mac, 6);
		f->has_ip4 = has_ip4;
		f->ip4 = ip4;
		f->has_ip6 = has_ip6;
		if (has_ip6)
			memcpy(f->ip6, ip6, 16);
		f->nb_suffix = nbsfx;
	}
	seen_hit(&f->s, c->ts);
}

static struct svc_fact *add_svc(struct fctx *c, int src, uint32_t ip4, const char *type,
				const char *instance, uint16_t port)
{
	char key[512];
	snprintf(key, sizeof(key), "svc|%u|%d|%u|%s|%s|%u", c->vid, src, ip4, type, instance, port);
	struct svc_fact *f;
	int cr;
	FACT_GET(c->o, c->o->svcs, key, f, cr);
	if (!f)
		return NULL;
	if (cr) {
		f->vid = c->vid;
		f->src = src;
		f->ip4 = ip4;
		copy_str(f->type, sizeof(f->type), type);
		copy_str(f->instance, sizeof(f->instance), instance);
		f->port = port;
		if (c->has_mac && !mac_is_multicast(c->src)) {
			f->has_mac = 1;
			memcpy(f->mac, c->src, 6);
		}
	}
	seen_hit(&f->s, c->ts);
	return f;
}

/* Strips a trailing ".local" (mDNS) and returns the label part. */
static void short_name(char *dst, size_t dsz, const char *name)
{
	copy_str(dst, dsz, name);
	size_t l = strlen(dst);
	if (l > 6 && !strcmp(dst + l - 6, ".local"))
		dst[l - 6] = 0;
}

/* -------------------------------------------------------- app layer --- */

static void on_dhcp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_dhcp d;
	if (nm_dhcp_parse(p, n, &d) != 0) {
		BAD(c->o, P_DHCP);
		return;
	}
	OK(c->o, P_DHCP);
	struct obs *o = c->o;
	if (d.op == 2 && (d.msgtype == DHCP_OFFER || d.msgtype == DHCP_ACK || d.msgtype == DHCP_NAK)) {
		uint32_t sid = d.has_server_id ? d.server_id : c->sip;
		char key[128], m[18] = "";
		if (c->has_mac)
			fmt_mac(m, c->src);
		snprintf(key, sizeof(key), "dhcp|%u|%u|%s", c->vid, sid, m);
		struct dhcp_server *s;
		int cr;
		FACT_GET(o, o->dhcps, key, s, cr);
		if (!s)
			return;
		if (cr) {
			s->vid = c->vid;
			s->server_id = sid;
			s->ip = c->sip;
			if (c->has_mac)
				memcpy(s->mac, c->src, 6);
		}
		if (d.giaddr)
			s->relay = 1;
		if (d.msgtype == DHCP_OFFER)
			seen_hit(&s->offer, c->ts);
		else if (d.msgtype == DHCP_ACK)
			seen_hit(&s->ack, c->ts);
		else
			seen_hit(&s->nak, c->ts);
		if (d.msgtype == DHCP_NAK)
			return;
		if (d.has_mask) {
			s->has_mask = 1;
			s->mask = d.mask;
		}
		if (d.nrouters) {
			s->nrouters = d.nrouters;
			memcpy(s->routers, d.routers, sizeof(s->routers));
		}
		if (d.ndns) {
			s->ndns = d.ndns;
			memcpy(s->dns, d.dns, sizeof(s->dns));
		}
		if (d.domain[0])
			copy_str(s->domain, sizeof(s->domain), d.domain);
		if (d.has_lease)
			s->lease = d.lease;
		if (d.yiaddr) {
			if (!s->pool_lo || d.yiaddr < s->pool_lo)
				s->pool_lo = d.yiaddr;
			if (d.yiaddr > s->pool_hi)
				s->pool_hi = d.yiaddr;
		}
		if (d.msgtype == DHCP_ACK && d.yiaddr && d.htype == 1 && d.hlen == 6) {
			snprintf(key, sizeof(key), "lease|%u|%02x%02x%02x%02x%02x%02x|%u", c->vid,
				 d.chaddr[0], d.chaddr[1], d.chaddr[2], d.chaddr[3], d.chaddr[4],
				 d.chaddr[5], d.yiaddr);
			struct dhcp_lease *l;
			FACT_GET(o, o->leases, key, l, cr);
			if (l) {
				if (cr) {
					l->vid = c->vid;
					memcpy(l->chaddr, d.chaddr, 6);
					l->ip = d.yiaddr;
					l->server_ip = sid;
				}
				seen_hit(&l->s, c->ts);
			}
			struct station *st = obs_station(o, d.chaddr);
			if (st) {
				st->dhcp_lease_ip = d.yiaddr;
				seen_hit(&st->dhcp_lease, c->ts);
			}
			if (d.hostname[0])
				add_name(c, NS_DHCP, d.hostname, 1, d.chaddr, 1, d.yiaddr, 0, NULL, 0);
		}
	} else if (d.op == 1 && d.htype == 1 && d.hlen == 6 && !mac_is_multicast(d.chaddr)) {
		struct station *st = obs_station(o, d.chaddr);
		if (!st)
			return;
		seen_hit(&st->dhcp_client, c->ts);
		if (d.hostname[0])
			copy_str(st->dhcp_hostname, sizeof(st->dhcp_hostname), d.hostname);
		if (d.vendor[0])
			copy_str(st->dhcp_vendor, sizeof(st->dhcp_vendor), d.vendor);
		if (d.fqdn[0])
			copy_str(st->dhcp_fqdn, sizeof(st->dhcp_fqdn), d.fqdn);
		if (d.nprl) {
			st->nprl = d.nprl;
			memcpy(st->prl, d.prl, (size_t)d.nprl);
		}
		uint32_t ip = d.has_req_ip ? d.req_ip : d.ciaddr;
		if (ip)
			st->dhcp_req_ip = ip;
		if (d.hostname[0])
			add_name(c, NS_DHCP, d.hostname, 1, d.chaddr, ip != 0, ip, 0, NULL, 0);
		if (d.fqdn[0])
			add_name(c, NS_DHCP_FQDN, d.fqdn, 1, d.chaddr, ip != 0, ip, 0, NULL, 0);
	}
}

/* "20.1.168.192.in-addr.arpa" -> 192.168.1.20 */
static int reverse4(const char *name, uint32_t *ip)
{
	unsigned a, b, cc, d;
	char tail[32];
	if (sscanf(name, "%u.%u.%u.%u.%31s", &a, &b, &cc, &d, tail) != 5)
		return -1;
	if (strcmp(tail, "in-addr.arpa") || a > 255 || b > 255 || cc > 255 || d > 255)
		return -1;
	*ip = d << 24 | cc << 16 | b << 8 | a;
	return 0;
}

static _Thread_local struct nm_dns dnsbuf;

static void on_dns(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_dns *d = &dnsbuf;
	if (nm_dns_parse(p, n, d) != 0) {
		BAD(c->o, P_DNS);
		return;
	}
	OK(c->o, P_DNS);
	if (!d->qr || d->opcode != 0)
		return;
	struct obs *o = c->o;
	char key[128];
	char a[46];
	if (c->v6)
		fmt_ip6(a, c->sip6);
	else
		fmt_ip4(a, c->sip);
	snprintf(key, sizeof(key), "dns|%u|%s", c->vid, a);
	struct dns_server *s;
	int cr;
	FACT_GET(o, o->dnss, key, s, cr);
	if (!s)
		return;
	if (cr) {
		s->vid = c->vid;
		s->v6 = c->v6;
		s->ip = c->sip;
		memcpy(s->ip6, c->sip6, 16);
		if (c->has_mac)
			memcpy(s->mac, c->src, 6);
	}
	seen_hit(&s->responses, c->ts);
	if (d->aa)
		s->authoritative++;
	if (!c->v6) {
		int known = 0;
		for (uint32_t i = 0; i < s->clients && i < 8; i++)
			if (s->client_ip[i] == c->dip)
				known = 1;
		if (!known) {
			if (s->clients < 8)
				s->client_ip[s->clients] = c->dip;
			s->clients++;
		}
	}
	for (int i = 0; i < d->nrr; i++) {
		const struct nm_dns_rr *rr = &d->rr[i];
		if (rr->section != DNS_SEC_AN)
			continue;
		uint32_t ip;
		if (rr->type == DNS_A && ip4_is_private(rr->d.a) && !ip4_is_special(rr->d.a) &&
		    (rr->d.a >> 24) != 127)
			add_name(c, NS_DNS_A, rr->name, 0, NULL, 1, rr->d.a, 0, NULL, 0);
		else if (rr->type == DNS_PTR && reverse4(rr->name, &ip) == 0 && ip4_is_private(ip) &&
			 (ip >> 24) != 127)
			add_name(c, NS_DNS_PTR, rr->d.target, 0, NULL, 1, ip, 0, NULL, 0);
	}
}

static _Thread_local struct nm_mdns mdnsbuf;

static void on_mdns(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_dns *d = &dnsbuf;
	struct nm_mdns *m = &mdnsbuf;
	if (nm_dns_parse(p, n, d) != 0 || nm_mdns_interpret(d, m) != 0) {
		BAD(c->o, P_MDNS);
		return;
	}
	OK(c->o, P_MDNS);
	if (!m->response)
		return;
	char nm[128];
	for (int i = 0; i < m->nhost; i++) {
		const struct nm_sd_host *h = &m->host[i];
		short_name(nm, sizeof(nm), h->name);
		int same = !h->v6 && h->ip4 == c->sip;
		add_name(c, NS_MDNS, nm, same && c->has_mac, c->src, !h->v6, h->ip4, h->v6, h->ip6, 0);
	}
	for (int i = 0; i < m->nsvc; i++) {
		const struct nm_sd_service *s = &m->svc[i];
		/* attach the service to the address of its SRV target if the
		 * same message carries it, else to the sender */
		uint32_t ip = c->v6 ? 0 : c->sip;
		for (int k = 0; k < m->nhost; k++)
			if (!m->host[k].v6 && s->target[0] && !strcmp(m->host[k].name, s->target))
				ip = m->host[k].ip4;
		struct svc_fact *f = add_svc(c, SS_DNSSD, ip, s->type, s->instance, s->port);
		if (f) {
			if (s->target[0])
				copy_str(f->target, sizeof(f->target), s->target);
			if (s->txt[0])
				copy_str(f->extra, sizeof(f->extra), s->txt);
			if (s->port && !f->port)
				f->port = s->port;
		}
	}
}

static void on_llmnr(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_llmnr l;
	if (nm_llmnr_parse(p, n, &l) != 0) {
		BAD(c->o, P_LLMNR);
		return;
	}
	OK(c->o, P_LLMNR);
	if (!l.response)
		return;
	for (int i = 0; i < l.nans; i++) {
		const struct nm_sd_host *h = &l.ans[i];
		int same = !h->v6 && h->ip4 == c->sip;
		add_name(c, NS_LLMNR, h->name, same && c->has_mac, c->src, !h->v6, h->ip4, h->v6,
			 h->ip6, 0);
	}
}

static void on_nbns(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_nbns b;
	if (nm_nbns_parse(p, n, &b) != 0) {
		BAD(c->o, P_NBNS);
		return;
	}
	OK(c->o, P_NBNS);
	int reg = !b.response && (b.opcode == NBNS_OP_REGISTER || b.opcode == NBNS_OP_REFRESH ||
				  b.opcode == NBNS_OP_MULTIHOMED);
	int pos = b.response && b.opcode == 0 && b.rcode == 0 && b.rr_type == 0x20;
	if ((reg || pos) && b.has_rr && b.naddr) {
		for (int i = 0; i < b.naddr; i++) {
			if (b.addr_flags[i] & 0x8000)
				continue; /* group name (workgroup) */
			int same = b.addr[i] == c->sip;
			add_name(c, NS_NBNS, b.rr.name, same && c->has_mac, c->src, 1, b.addr[i], 0,
				 NULL, b.rr.suffix);
			if (b.rr.suffix == 0x20)
				add_svc(c, SS_NBNS, b.addr[i], "smb", b.rr.name, 445);
		}
	}
	if (b.response && b.rr_type == 0x21) {
		for (int i = 0; i < b.nnames; i++) {
			if (b.names[i].flags & 0x8000)
				continue;
			if (b.names[i].suffix == 0x00)
				add_name(c, NS_NBNS, b.names[i].name, c->has_mac, c->src, 1, c->sip, 0,
					 NULL, 0);
			else if (b.names[i].suffix == 0x20)
				add_svc(c, SS_NBNS, c->sip, "smb", b.names[i].name, 445);
		}
	}
}

static uint16_t url_port(const char *url)
{
	const char *h = strstr(url, "://");
	if (!h)
		return 0;
	h += 3;
	const char *slash = strchr(h, '/');
	const char *colon = strchr(h, ':');
	if (!colon || (slash && colon > slash))
		return strncmp(url, "https", 5) ? 80 : 443;
	long v = strtol(colon + 1, NULL, 10);
	return v > 0 && v < 65536 ? (uint16_t)v : 0;
}

static void on_ssdp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_ssdp s;
	if (nm_ssdp_parse(p, n, &s) != 0) {
		BAD(c->o, P_SSDP);
		return;
	}
	OK(c->o, P_SSDP);
	if (c->v6 || s.kind == SSDP_MSEARCH)
		return;
	if (s.kind == SSDP_NOTIFY && strcmp(s.nts, "ssdp:alive"))
		return;
	const char *type = s.kind == SSDP_NOTIFY ? s.nt : s.st;
	if (!type[0])
		return;
	char key[64];
	snprintf(key, sizeof(key), "ssdp|%u|%u", c->vid, c->sip);
	struct ssdp_fact *f;
	int cr;
	FACT_GET(c->o, c->o->ssdp, key, f, cr);
	if (f) {
		if (cr) {
			f->vid = c->vid;
			f->ip = c->sip;
			if (c->has_mac)
				memcpy(f->mac, c->src, 6);
		}
		seen_hit(&f->s, c->ts);
		if (s.server[0])
			copy_str(f->server, sizeof(f->server), s.server);
		if (s.location[0])
			copy_str(f->location, sizeof(f->location), s.location);
		int have = 0;
		for (int i = 0; i < f->ntypes; i++)
			if (!strcmp(f->types[i], type))
				have = 1;
		if (!have && f->ntypes < 8)
			copy_str(f->types[f->ntypes++], sizeof(f->types[0]), type);
	}
	/* device / service types are services; uuid-only and rootdevice
	 * announcements just repeat the device */
	if (strncmp(type, "urn:", 4) == 0) {
		struct svc_fact *sv = add_svc(c, SS_SSDP, c->sip, type, "", url_port(s.location));
		if (sv && s.server[0])
			copy_str(sv->extra, sizeof(sv->extra), s.server);
	}
}

static void on_rip(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_rip r;
	if (nm_rip_parse(p, n, &r) != 0) {
		BAD(c->o, P_RIP);
		return;
	}
	OK(c->o, P_RIP);
	if (r.cmd != 2)
		return;
	char key[64];
	snprintf(key, sizeof(key), "rip|%u|%u", c->vid, c->sip);
	struct rip_fact *f;
	int cr;
	FACT_GET(c->o, c->o->rip, key, f, cr);
	if (!f)
		return;
	if (cr) {
		f->vid = c->vid;
		f->src_ip = c->sip;
		if (c->has_mac)
			memcpy(f->src_mac, c->src, 6);
	}
	f->version = r.version;
	seen_hit(&f->s, c->ts);
	for (int i = 0; i < r.nrte; i++) {
		if (r.rte[i].afi != 2)
			continue;
		int k;
		for (k = 0; k < f->nrte; k++)
			if (f->rte[k].addr == r.rte[i].addr && f->rte[k].mask == r.rte[i].mask)
				break;
		if (k == f->nrte) {
			if (f->nrte >= 32)
				continue;
			f->nrte++;
		}
		f->rte[k].addr = r.rte[i].addr;
		f->rte[k].mask = r.rte[i].mask;
		f->rte[k].nexthop = r.rte[i].nexthop;
		f->rte[k].metric = r.rte[i].metric;
	}
}

static void on_udp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_udp u;
	if (nm_udp_parse(p, n, &u) != 0) {
		BAD(c->o, P_UDP);
		return;
	}
	OK(c->o, P_UDP);
	const uint8_t *pl = p + u.payload_off;
	size_t pn = u.payload_len;
	if (!c->v6 && ((u.sport == 67 && u.dport == 68) || (u.sport == 68 && u.dport == 67) ||
		       (u.sport == 67 && u.dport == 67)))
		on_dhcp(c, pl, pn);
	else if (u.sport == 5353 || u.dport == 5353)
		on_mdns(c, pl, pn);
	else if (u.sport == 53)
		on_dns(c, pl, pn);
	else if (u.sport == 5355 || u.dport == 5355)
		on_llmnr(c, pl, pn);
	else if (!c->v6 && (u.sport == 137 || u.dport == 137))
		on_nbns(c, pl, pn);
	else if (u.dport == 1900 || u.sport == 1900)
		on_ssdp(c, pl, pn);
	else if (!c->v6 && u.sport == 520 && u.dport == 520)
		on_rip(c, pl, pn);
}

static void on_tcp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_tcp t;
	if (nm_tcp_parse(p, n, &t) != 0) {
		BAD(c->o, P_TCP);
		return;
	}
	OK(c->o, P_TCP);
	if (!(t.flags & TCP_SYN) || (t.flags & (TCP_RST | TCP_FIN)))
		return;
	int synack = (t.flags & TCP_ACK) != 0;
	char a[46], key[256];
	if (c->v6)
		fmt_ip6(a, c->sip6);
	else
		fmt_ip4(a, c->sip);
	snprintf(key, sizeof(key), "fp|%u|%s|%d|%u|%u|%u|%d|%s|%d", c->vid, a, synack, c->ttl,
		 t.window, t.mss, t.has_ws ? t.wscale : -1, t.optsig, c->df);
	struct fp_fact *f;
	int cr;
	FACT_GET(c->o, c->o->fps, key, f, cr);
	if (f) {
		if (cr) {
			f->vid = c->vid;
			f->v6 = c->v6;
			f->ip4 = c->sip;
			memcpy(f->ip6, c->sip6, 16);
			if (c->has_mac)
				memcpy(f->mac, c->src, 6);
			f->synack = synack;
			f->ttl = c->ttl;
			f->df = c->df;
			f->win = t.window;
			f->mss = t.has_mss ? t.mss : 0;
			f->ws = t.has_ws ? t.wscale : -1;
			copy_str(f->optsig, sizeof(f->optsig), t.optsig);
		}
		seen_hit(&f->s, c->ts);
	}
	if (synack && !c->v6) {
		char ty[16];
		snprintf(ty, sizeof(ty), "tcp/%u", t.sport);
		add_svc(c, SS_TCP, c->sip, ty, "", t.sport);
	}
}

static void on_ospf(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_ospf h;
	if (nm_ospf_parse(p, n, &h) != 0) {
		BAD(c->o, P_OSPF);
		return;
	}
	OK(c->o, P_OSPF);
	if (h.type != 1)
		return;
	char key[64];
	snprintf(key, sizeof(key), "ospf|%u|%u", c->vid, h.router_id);
	struct ospf_fact *f;
	int cr;
	FACT_GET(c->o, c->o->ospf, key, f, cr);
	if (!f)
		return;
	f->vid = c->vid;
	f->router_id = h.router_id;
	f->src_ip = c->sip;
	if (c->has_mac)
		memcpy(f->src_mac, c->src, 6);
	f->area = h.area_id;
	f->mask = h.mask;
	f->hello = h.hello_int;
	f->dead = h.dead_int;
	f->dr = h.dr;
	f->bdr = h.bdr;
	f->prio = h.prio;
	f->nnbr = h.nnbr;
	memcpy(f->nbr, h.nbr, sizeof(uint32_t) * (size_t)h.nnbr);
	seen_hit(&f->s, c->ts);
}

static void on_vrrp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_vrrp v;
	if (nm_vrrp_parse(p, n, c->v6, &v) != 0) {
		BAD(c->o, P_VRRP);
		return;
	}
	OK(c->o, P_VRRP);
	if (c->v6)
		return;
	char key[64];
	snprintf(key, sizeof(key), "vrrp|%u|%u|%u", c->vid, v.vrid, c->sip);
	struct vrrp_fact *f;
	int cr;
	FACT_GET(c->o, c->o->vrrp, key, f, cr);
	if (!f)
		return;
	f->vid = c->vid;
	f->vrid = v.vrid;
	f->src_ip = c->sip;
	if (c->has_mac)
		memcpy(f->src_mac, c->src, 6);
	f->prio = v.prio;
	f->version = v.version;
	f->nip = v.nip;
	memcpy(f->vip, v.ip4, sizeof(uint32_t) * (size_t)v.nip);
	seen_hit(&f->s, c->ts);
}

/* ------------------------------------------------------------ L3 ------ */

static void ip_hit4(struct fctx *c)
{
	struct obs *o = c->o;
	if (c->sip && !ip4_is_special(c->sip)) {
		struct ip4info *s = obs_ip4(o, c->vid, c->sip);
		if (s) {
			seen_hit(&s->as_src, c->ts);
			if (c->has_mac && !mac_is_multicast(c->src))
				macref_add(s->src_mac, c->src);
			if (c->ttl > s->ttl_max)
				s->ttl_max = c->ttl;
		}
	}
	if (c->dip && c->dip != 0xffffffffu && !ip4_is_multicast(c->dip)) {
		struct ip4info *d = obs_ip4(o, c->vid, c->dip);
		if (d) {
			seen_hit(&d->as_dst, c->ts);
			if (c->has_mac && !mac_is_multicast(c->dst))
				macref_add(d->dst_mac, c->dst);
			if (c->has_mac && !memcmp(c->dst, BCAST, 6))
				seen_hit(&d->bcast_dst, c->ts);
		}
	}
}

static void on_ip4(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_ip4 ip;
	if (nm_ip4_parse(p, n, &ip) != 0) {
		BAD(c->o, P_IP4);
		return;
	}
	OK(c->o, P_IP4);
	c->v6 = 0;
	c->sip = ip.src;
	c->dip = ip.dst;
	c->ttl = ip.ttl;
	c->df = ip.df;
	ip_hit4(c);
	if (ip.frag_offset != 0)
		return;
	const uint8_t *pl = p + ip.payload_off;
	switch (ip.proto) {
	case 6:
		on_tcp(c, pl, ip.payload_len);
		break;
	case 17:
		on_udp(c, pl, ip.payload_len);
		break;
	case 89:
		on_ospf(c, pl, ip.payload_len);
		break;
	case 112:
		on_vrrp(c, pl, ip.payload_len);
		break;
	default:
		break;
	}
}

static void on_icmp6(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_icmp6 ic;
	if (nm_icmp6_parse(p, n, &ic) != 0) {
		BAD(c->o, P_ICMP6);
		return;
	}
	OK(c->o, P_ICMP6);
	struct obs *o = c->o;
	if (ic.type == ICMP6_RA && c->has_mac) {
		char key[64], m[18];
		fmt_mac(m, c->src);
		snprintf(key, sizeof(key), "ra|%u|%s", c->vid, m);
		struct ra_fact *f;
		int cr;
		FACT_GET(o, o->ra, key, f, cr);
		if (!f)
			return;
		f->vid = c->vid;
		memcpy(f->src_mac, c->src, 6);
		memcpy(f->src_ip, c->sip6, 16);
		f->lifetime = ic.router_lifetime;
		f->flags = ic.ra_flags;
		if (ic.mtu)
			f->mtu = ic.mtu;
		f->npfx = ic.nprefix;
		for (int i = 0; i < ic.nprefix; i++) {
			memcpy(f->pfx[i].prefix, ic.prefix[i].prefix, 16);
			f->pfx[i].plen = ic.prefix[i].plen;
			f->pfx[i].flags = ic.prefix[i].flags;
		}
		f->nrdnss = ic.nrdnss;
		memcpy(f->rdnss, ic.rdnss, sizeof(f->rdnss));
		seen_hit(&f->s, c->ts);
	} else if (ic.type == ICMP6_NA && ic.has_tlla) {
		struct ip6info *i6 = obs_ip6(o, c->vid, ic.target);
		if (i6) {
			seen_hit(&i6->nd, c->ts);
			memcpy(i6->nd_mac, ic.tlla, 6);
		}
	} else if (ic.type == ICMP6_NS && ic.has_slla && !ip6_is_multicast(c->sip6)) {
		static const uint8_t zero[16];
		if (memcmp(c->sip6, zero, 16) != 0) {
			struct ip6info *i6 = obs_ip6(o, c->vid, c->sip6);
			if (i6) {
				seen_hit(&i6->nd, c->ts);
				memcpy(i6->nd_mac, ic.slla, 6);
			}
		}
	}
}

static void on_ip6(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_ip6 ip;
	if (nm_ip6_parse(p, n, &ip) != 0) {
		BAD(c->o, P_IP6);
		return;
	}
	OK(c->o, P_IP6);
	c->v6 = 1;
	memcpy(c->sip6, ip.src, 16);
	memcpy(c->dip6, ip.dst, 16);
	c->sip = c->dip = 0;
	c->ttl = ip.hlim;
	c->df = 0;
	static const uint8_t zero[16];
	struct obs *o = c->o;
	if (memcmp(ip.src, zero, 16) && !ip6_is_multicast(ip.src)) {
		struct ip6info *s = obs_ip6(o, c->vid, ip.src);
		if (s) {
			seen_hit(&s->as_src, c->ts);
			if (c->has_mac && !mac_is_multicast(c->src))
				macref_add(s->src_mac, c->src);
			if (ip.hlim > s->hlim_max)
				s->hlim_max = ip.hlim;
		}
	}
	if (!ip6_is_multicast(ip.dst) && memcmp(ip.dst, zero, 16)) {
		struct ip6info *d = obs_ip6(o, c->vid, ip.dst);
		if (d) {
			seen_hit(&d->as_dst, c->ts);
			if (c->has_mac && !mac_is_multicast(c->dst))
				macref_add(d->dst_mac, c->dst);
		}
	}
	if (ip.fragment)
		return;
	const uint8_t *pl = p + ip.payload_off;
	switch (ip.proto) {
	case 58:
		on_icmp6(c, pl, ip.payload_len);
		break;
	case 6:
		on_tcp(c, pl, ip.payload_len);
		break;
	case 17:
		on_udp(c, pl, ip.payload_len);
		break;
	case 112:
		on_vrrp(c, pl, ip.payload_len);
		break;
	default:
		break;
	}
}

static void on_arp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_arp a;
	if (nm_arp_parse(p, n, &a) != 0) {
		BAD(c->o, P_ARP);
		return;
	}
	OK(c->o, P_ARP);
	struct obs *o = c->o;
	if (a.spa && !ip4_is_special(a.spa) && !mac_is_multicast(a.sha) && !mac_is_zero(a.sha)) {
		struct ip4info *i = obs_ip4(o, c->vid, a.spa);
		if (i) {
			if (i->arp.count && memcmp(i->arp_mac, a.sha, 6))
				i->arp_macs++;
			else if (!i->arp.count)
				i->arp_macs = 1;
			memcpy(i->arp_mac, a.sha, 6);
			seen_hit(&i->arp, c->ts);
			if (a.spa == a.tpa)
				seen_hit(&i->gratuitous, c->ts);
		}
		obs_station(o, a.sha);
	}
	if (a.op == 1 && a.tpa && a.tpa != a.spa && !ip4_is_special(a.tpa)) {
		struct ip4info *i = obs_ip4(o, c->vid, a.tpa);
		if (i)
			seen_hit(&i->arp_target, c->ts);
	}
}

/* ------------------------------------------------------------ L2 ------ */

static void on_stp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_stp s;
	if (nm_stp_parse(p, n, &s) != 0) {
		BAD(c->o, P_STP);
		return;
	}
	OK(c->o, P_STP);
	if (!c->has_mac)
		return;
	char key[64], m[18];
	fmt_mac(m, s.type == 0x80 ? c->src : s.bridge_mac);
	snprintf(key, sizeof(key), "stp|%u|%s", c->vid, m);
	struct stp_fact *f;
	int cr;
	FACT_GET(c->o, c->o->stp, key, f, cr);
	if (!f)
		return;
	f->vid = c->vid;
	memcpy(f->src_mac, c->src, 6);
	if (s.type == 0x80) {
		if (cr)
			memcpy(f->bridge_mac, c->src, 6);
		seen_hit(&f->tcn, c->ts);
		return;
	}
	memcpy(f->bridge_mac, s.bridge_mac, 6);
	f->bridge_prio = s.bridge_prio;
	memcpy(f->root_mac, s.root_mac, 6);
	f->root_prio = s.root_prio;
	f->root_cost = s.root_cost;
	f->version = s.version;
	int have = 0;
	for (int i = 0; i < f->nports; i++)
		if (f->ports[i] == s.port_id)
			have = 1;
	if (!have && f->nports < 8)
		f->ports[f->nports++] = s.port_id;
	seen_hit(&f->s, c->ts);
}

static struct lldp_fact *lldp_get(struct fctx *c, int cdp, const char *id)
{
	char key[200];
	snprintf(key, sizeof(key), "lldp|%u|%d|%s", c->vid, cdp, id);
	struct lldp_fact *f;
	int cr;
	FACT_GET(c->o, c->o->lldp, key, f, cr);
	if (f && cr) {
		f->vid = c->vid;
		f->cdp = cdp;
	}
	return f;
}

static void on_lldp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_lldp l;
	if (nm_lldp_parse(p, n, &l) != 0) {
		BAD(c->o, P_LLDP);
		return;
	}
	OK(c->o, P_LLDP);
	struct lldp_fact *f = lldp_get(c, 0, l.chassis_str);
	if (!f)
		return;
	if (c->has_mac)
		memcpy(f->src_mac, c->src, 6);
	copy_str(f->chassis, sizeof(f->chassis), l.chassis_str);
	copy_str(f->port, sizeof(f->port), l.port_str);
	copy_str(f->sysname, sizeof(f->sysname), l.sysname);
	copy_str(f->sysdesc, sizeof(f->sysdesc), l.sysdesc);
	uint16_t cp = l.caps_enabled ? l.caps_enabled : l.caps;
	f->caps = ((cp & LLDP_CAP_ROUTER) ? CAPN_ROUTER : 0) |
		  ((cp & LLDP_CAP_BRIDGE) ? CAPN_BRIDGE : 0) |
		  ((cp & LLDP_CAP_WLAN_AP) ? CAPN_AP : 0) | ((cp & LLDP_CAP_PHONE) ? CAPN_PHONE : 0) |
		  ((cp & LLDP_CAP_STATION) ? CAPN_STATION : 0);
	f->has_mgmt4 = l.has_mgmt4;
	f->mgmt4 = l.mgmt4;
	f->has_vlan = l.has_pvid;
	f->native_vlan = l.pvid;
	seen_hit(&f->s, c->ts);
}

static void on_cdp(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_cdp d;
	if (nm_cdp_parse(p, n, &d) != 0) {
		BAD(c->o, P_CDP);
		return;
	}
	OK(c->o, P_CDP);
	char id[130];
	if (d.devid[0]) {
		copy_str(id, sizeof(id), d.devid);
	} else if (c->has_mac) {
		fmt_mac(id, c->src);
	} else {
		return;
	}
	struct lldp_fact *f = lldp_get(c, 1, id);
	if (!f)
		return;
	if (c->has_mac)
		memcpy(f->src_mac, c->src, 6);
	copy_str(f->chassis, sizeof(f->chassis), id);
	copy_str(f->sysname, sizeof(f->sysname), d.devid);
	copy_str(f->port, sizeof(f->port), d.portid);
	copy_str(f->platform, sizeof(f->platform), d.platform);
	copy_str(f->sysdesc, sizeof(f->sysdesc), d.swver);
	f->caps = ((d.caps & CDP_CAP_ROUTER) ? CAPN_ROUTER : 0) |
		  ((d.caps & (CDP_CAP_SWITCH | CDP_CAP_TBRIDGE | CDP_CAP_SRBRIDGE)) ? CAPN_BRIDGE : 0) |
		  ((d.caps & CDP_CAP_HOST) ? CAPN_STATION : 0);
	if (d.naddr) {
		f->has_mgmt4 = 1;
		f->mgmt4 = d.addr[0];
	}
	f->has_vlan = d.has_native_vlan;
	f->native_vlan = d.native_vlan;
	seen_hit(&f->s, c->ts);
}

static void dispatch_l3(struct fctx *c, uint16_t etype, const uint8_t *p, size_t n)
{
	switch (etype) {
	case ETH_P_IPV4:
		on_ip4(c, p, n);
		break;
	case ETH_P_IPV6:
		on_ip6(c, p, n);
		break;
	case ETH_P_ARP:
		on_arp(c, p, n);
		break;
	case ETH_P_LLDP:
		on_lldp(c, p, n);
		break;
	default:
		break;
	}
}

static void l2_account(struct fctx *c, int tagged)
{
	struct obs *o = c->o;
	if (!c->has_mac)
		return;
	c->bcast = !memcmp(c->dst, BCAST, 6);
	c->mcast = mac_is_multicast(c->dst);
	if (!mac_is_multicast(c->src) && !mac_is_zero(c->src)) {
		struct station *s = obs_station(o, c->src);
		if (s) {
			seen_hit(&s->tx, c->ts);
			if (!c->mcast)
				s->tx_unicast++;
			if (c->outgoing)
				s->outgoing++;
			static const uint8_t ieee[5] = { 0x01, 0x80, 0xc2, 0x00, 0x00 };
			static const uint8_t cisco[5] = { 0x01, 0x00, 0x0c, 0xcc, 0xcc };
			if ((!memcmp(c->dst, ieee, 5) && c->dst[5] < 0x10) ||
			    (!memcmp(c->dst, cisco, 5) && (c->dst[5] & 0xfe) == 0xcc)) {
				s->l2ctl_tx++;
				if (c->dst[5] == 0x00 && c->dst[1] == 0x80)
					s->stp_tx++;
			}
			if (!tagged) {
				s->untagged = 1;
			} else {
				int have = 0;
				for (int i = 0; i < s->nvid; i++)
					if (s->vid[i] == c->vid)
						have = 1;
				if (!have && s->nvid < NM_MAXVID)
					s->vid[s->nvid++] = c->vid;
			}
		}
	}
	if (!c->mcast && !mac_is_zero(c->dst)) {
		o->unicast_frames++;
		struct station *d = obs_station(o, c->dst);
		if (d) {
			seen_hit(&d->rx, c->ts);
			d->rx_unicast++;
		}
	}
	if (tagged) {
		char key[32];
		snprintf(key, sizeof(key), "vlan|%u", c->vid);
		struct vlan_fact *v;
		int cr;
		FACT_GET(o, o->vlans, key, v, cr);
		if (v) {
			v->vid = c->vid;
			seen_hit(&v->s, c->ts);
		}
	}
}

static void on_eth(struct fctx *c, const uint8_t *p, size_t n)
{
	struct nm_eth e;
	if (nm_eth_parse(p, n, &e) != 0) {
		BAD(c->o, P_ETH);
		return;
	}
	OK(c->o, P_ETH);
	c->has_mac = 1;
	memcpy(c->src, e.src, 6);
	memcpy(c->dst, e.dst, 6);
	/* the innermost tag identifies the customer VLAN */
	c->vid = e.ntags ? e.tag[e.ntags - 1].vid : 0;
	l2_account(c, e.ntags > 0);
	const uint8_t *pl = p + e.payload_off;
	if (e.llc && e.dsap == 0x42 && e.ssap == 0x42) {
		on_stp(c, pl, e.payload_len);
		return;
	}
	if (e.snap && e.snap_oui == 0x00000c && e.snap_pid == 0x2000) {
		on_cdp(c, pl, e.payload_len);
		return;
	}
	if (e.ethertype)
		dispatch_l3(c, e.ethertype, pl, e.payload_len);
}

/* Linux cooked capture v1 (DLT_LINUX_SLL) */
static void on_sll(struct fctx *c, const uint8_t *p, size_t n, int v2)
{
	uint16_t pkttype, hatype, halen, proto;
	const uint8_t *addr;
	size_t hl = v2 ? 20 : 16;
	if (n < hl) {
		BAD(c->o, P_ETH);
		return;
	}
	if (v2) {
		proto = (uint16_t)(p[0] << 8 | p[1]);
		hatype = (uint16_t)(p[8] << 8 | p[9]);
		pkttype = p[10];
		halen = p[11];
		addr = p + 12;
	} else {
		pkttype = (uint16_t)(p[0] << 8 | p[1]);
		hatype = (uint16_t)(p[2] << 8 | p[3]);
		halen = (uint16_t)(p[4] << 8 | p[5]);
		addr = p + 6;
		proto = (uint16_t)(p[14] << 8 | p[15]);
	}
	OK(c->o, P_ETH);
	if (hatype == 1 && halen == 6) {
		c->has_mac = 0; /* destination is unknown: no unicast accounting */
		memcpy(c->src, addr, 6);
		c->outgoing = pkttype == 4;
		struct station *s = obs_station(c->o, c->src);
		if (s) {
			seen_hit(&s->tx, c->ts);
			if (c->outgoing)
				s->outgoing++;
			s->untagged = 1;
		}
	}
	if (proto == 0x0004 && n > hl + 3 && p[hl] == 0x42 && p[hl + 1] == 0x42) {
		on_stp(c, p + hl + 3, n - hl - 3);
		return;
	}
	dispatch_l3(c, proto, p + hl, n - hl);
}

int nm_decode(struct obs *o, int linktype, double ts, const uint8_t *data, size_t caplen,
	      size_t origlen)
{
	struct fctx c;
	memset(&c, 0, sizeof(c));
	c.o = o;
	c.ts = ts;
	o->frames++;
	o->bytes += origlen;
	if (o->frames == 1 || ts < o->first_ts)
		o->first_ts = ts;
	if (ts > o->last_ts)
		o->last_ts = ts;
	switch (linktype) {
	case NM_LT_EN10MB:
		on_eth(&c, data, caplen);
		break;
	case NM_LT_LINUX_SLL:
		on_sll(&c, data, caplen, 0);
		break;
	case NM_LT_LINUX_SLL2:
		on_sll(&c, data, caplen, 1);
		break;
	case NM_LT_RAW:
	case NM_LT_RAW_ALT:
	case NM_LT_IPV4:
	case NM_LT_IPV6:
		if (caplen >= 1 && (data[0] >> 4) == 4)
			on_ip4(&c, data, caplen);
		else if (caplen >= 1 && (data[0] >> 4) == 6)
			on_ip6(&c, data, caplen);
		break;
	default:
		return -1;
	}
	return 0;
}

int nm_linktype_supported(int lt)
{
	return lt == NM_LT_EN10MB || lt == NM_LT_LINUX_SLL || lt == NM_LT_LINUX_SLL2 ||
	       lt == NM_LT_RAW || lt == NM_LT_RAW_ALT || lt == NM_LT_IPV4 || lt == NM_LT_IPV6;
}
