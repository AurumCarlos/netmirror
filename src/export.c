/* Lab plan: turns a model into nodes, segments and configuration, shared by
 * the containerlab and GNS3 writers. Only deductions at or above the
 * --min-confidence threshold are reproduced; everything else, and
 * everything that cannot be reproduced, is listed in LIMITATIONS.md. */
#include "export_plan.h"
#include "util.h"

#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

int export_name_ok(const char *n)
{
	size_t l = n ? strlen(n) : 0;
	return l > 0 && l <= 40 &&
	       strspn(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == l;
}

void plan_limit(struct plan *p, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	struct sb b;
	sb_init(&b);
	sb_vprintf(&b, fmt, ap);
	va_end(ap);
	VEC_PUSH(p->limits, sb_take(&b));
}

static double conf(const struct json *j)
{
	return json_get_num(j, "confidence", 0);
}

static const char *s_or(const struct json *j, const char *k, const char *def)
{
	const char *s = json_get_str(j, k);
	return s ? s : def;
}

/* --------------------------------------------------------- segments --- */

static struct pseg *seg_for_vlan(struct plan *p, int vlan)
{
	for (size_t i = 0; i < p->segs.n; i++)
		if (p->segs.v[i].vlan == vlan)
			return &p->segs.v[i];
	VEC_PUSH_ZERO(p->segs);
	struct pseg *s = &p->segs.v[p->segs.n - 1];
	s->vlan = vlan;
	/* host bridges are global: derive a short unique name from the lab name */
	uint64_t h = fnv1a64(p->lab, strlen(p->lab), 0x6e6d);
	snprintf(s->bridge, sizeof(s->bridge), "nm%06x-s%zu", (unsigned)(h & 0xffffff), p->segs.n);
	if (vlan)
		snprintf(s->label, sizeof(s->label), "VLAN %d", vlan);
	else
		snprintf(s->label, sizeof(s->label), "untagged");
	return s;
}

static struct pnet *net_find(struct plan *p, const char *subnet_id)
{
	for (size_t i = 0; i < p->nets.n; i++)
		if (!strcmp(p->nets.v[i].id, subnet_id))
			return &p->nets.v[i];
	return NULL;
}

static struct pnet *net_of_ip(struct plan *p, uint32_t ip)
{
	for (size_t i = 0; i < p->nets.n; i++) {
		struct pnet *n = &p->nets.v[i];
		if ((ip & plen_to_mask(n->plen)) == n->net)
			return n;
	}
	return NULL;
}

/* ------------------------------------------------------------ nodes --- */

static void clean_name(char *dst, size_t n, const char *src)
{
	size_t k = 0;
	int dash = 0;
	for (const char *s = src; *s && k + 1 < n && k < 24; s++) {
		int c = tolower((unsigned char)*s);
		if (isalnum(c)) {
			dst[k++] = (char)c;
			dash = 0;
		} else if (k && !dash) {
			dst[k++] = '-';
			dash = 1;
		}
	}
	while (k && dst[k - 1] == '-')
		k--;
	dst[k] = 0;
	if (k && isdigit((unsigned char)dst[0]) && k + 2 < n) {
		memmove(dst + 2, dst, k + 1);
		dst[0] = 'h';
		dst[1] = '-';
	}
}

static int name_taken(const struct plan *p, const struct pnode *self, const char *n)
{
	for (size_t i = 0; i < p->nodes.n; i++)
		if (&p->nodes.v[i] != self && !strcmp(p->nodes.v[i].name, n))
			return 1;
	return !strcmp(n, "internet");
}

static void node_name(struct plan *p, struct pnode *nd, const char *want, const char *fallback)
{
	char base[32];
	clean_name(base, sizeof(base), want && want[0] ? want : fallback);
	if (!base[0])
		snprintf(base, sizeof(base), "node");
	snprintf(nd->name, sizeof(nd->name), "%s", base);
	for (unsigned i = 2; name_taken(p, nd, nd->name) && i < 10000; i++)
		snprintf(nd->name, sizeof(nd->name), "%.24s-%u", base, i % 10000);
}

static struct pnode *node_new(struct plan *p, int kind)
{
	VEC_PUSH_ZERO(p->nodes);
	struct pnode *nd = &p->nodes.v[p->nodes.n - 1];
	nd->kind = kind;
	return nd;
}

static struct pif *if_add(struct pnode *nd, struct pseg *s, int segi)
{
	if (nd->nif >= PLAN_MAXIF)
		return NULL;
	struct pif *f = &nd->ifs[nd->nif++];
	memset(f, 0, sizeof(*f));
	f->seg = segi;
	(void)s;
	snprintf(f->name, sizeof(f->name), "eth%d", nd->nif % 100);
	return f;
}

static struct pif *if_on_seg(struct pnode *nd, int segi)
{
	for (int i = 0; i < nd->nif; i++)
		if (nd->ifs[i].seg == segi)
			return &nd->ifs[i];
	return NULL;
}

static int has_role(const struct json *h, const char *role, double minc, const struct json **out)
{
	struct json *r = json_get_arr(h, "roles");
	for (size_t i = 0; i < json_len(r); i++) {
		struct json *x = json_at(r, i);
		if (!strcmp(s_or(x, "role", ""), role) && conf(x) >= minc) {
			if (out)
				*out = x;
			return 1;
		}
	}
	return 0;
}

static const char *best_name(const struct json *h, double minc)
{
	struct json *n = json_get_arr(h, "names");
	for (size_t i = 0; i < json_len(n); i++)
		if (conf(json_at(n, i)) >= minc)
			return json_get_str(json_at(n, i), "name");
	return NULL;
}

static int seg_index(const struct plan *p, const struct pseg *s)
{
	return (int)(s - p->segs.v);
}

/* addresses of a host entity, one interface per segment */
static void node_addresses(struct plan *p, struct pnode *nd, const struct json *h, double minc)
{
	const char *mac = json_get_str(h, "mac");
	struct json *addrs = json_get_arr(h, "addresses");
	for (size_t i = 0; i < json_len(addrs); i++) {
		struct json *a = json_at(addrs, i);
		if (strcmp(s_or(a, "family", ""), "ipv4"))
			continue;
		const char *as = s_or(a, "address", "");
		if (conf(a) < minc) {
			plan_limit(p, "%s: address %s not reproduced (confidence %.2f)", nd->name, as, conf(a));
			continue;
		}
		const char *sid = json_get_str(a, "subnet");
		struct pnet *n = sid ? net_find(p, sid) : NULL;
		if (!n) {
			plan_limit(p, "%s: address %s is on no reproduced subnet", nd->name, as);
			continue;
		}
		int segi = n->seg;
		struct pif *f = if_on_seg(nd, segi);
		if (f && f->addr[0]) {
			plan_limit(p, "%s: secondary address %s on %s not reproduced", nd->name, as,
				   p->segs.v[segi].label);
			continue;
		}
		if (!f)
			f = if_add(nd, &p->segs.v[segi], segi);
		if (!f) {
			plan_limit(p, "%s: too many interfaces, %s dropped", nd->name, as);
			continue;
		}
		snprintf(f->addr, sizeof(f->addr), "%s", as);
		f->plen = n->plen;
		if (mac)
			snprintf(f->mac, sizeof(f->mac), "%s", mac);
	}
}

/* ------------------------------------------------------------- build --- */

static void plan_nets(struct plan *p, const struct json *m)
{
	struct json *ents = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *e = json_at(ents, i);
		if (strcmp(s_or(e, "type", ""), "subnet"))
			continue;
		const char *cidr = s_or(e, "cidr", "");
		if (strcmp(s_or(e, "family", ""), "ipv4")) {
			plan_limit(p, "IPv6 prefix %s not reproduced (the lab is IPv4 only)", cidr);
			continue;
		}
		if (strcmp(s_or(e, "location", ""), "local")) {
			p->remote_subnets++;
			plan_limit(p, "remote subnet %s (confidence %.2f) is not built; a router that announced it "
				      "carries it on a stub (dummy) interface, or on its loopback when the kernel has no dummy module (OSPF then announces a /32)",
				   cidr, conf(e));
			continue;
		}
		if (conf(e) < p->minc) {
			plan_limit(p, "subnet %s not reproduced (confidence %.2f)", cidr, conf(e));
			continue;
		}
		uint32_t net;
		int plen;
		if (parse_cidr4(cidr, &net, &plen) != 0)
			continue;
		struct json *v = json_get(e, "vlan");
		int vlan = v && v->t == J_NUM ? (int)fmin(fmax(v->n, 0), 4095) : 0;
		struct pseg *s = seg_for_vlan(p, vlan);
		VEC_PUSH_ZERO(p->nets);
		struct pnet *n = &p->nets.v[p->nets.n - 1];
		snprintf(n->id, sizeof(n->id), "%s", s_or(e, "id", ""));
		snprintf(n->cidr, sizeof(n->cidr), "%s", cidr);
		n->net = net;
		n->plen = plen;
		n->seg = seg_index(p, s);
		const char *gw = json_get_str(e, "gateway");
		snprintf(n->gw_id, sizeof(n->gw_id), "%s", gw ? gw : "");
	}
}

static const struct json *find_entity(const struct json *m, const char *id)
{
	struct json *ents = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(ents); i++)
		if (!strcmp(s_or(json_at(ents, i), "id", ""), id))
			return json_at(ents, i);
	return NULL;
}

/* default gateway address on a subnet: the address the gateway entity has there */
static void gateway_ip(const struct json *m, const struct pnet *n, char out[16])
{
	out[0] = 0;
	const struct json *g = n->gw_id[0] ? find_entity(m, n->gw_id) : NULL;
	struct json *addrs = g ? json_get_arr(g, "addresses") : NULL;
	for (size_t i = 0; i < json_len(addrs); i++) {
		uint32_t ip;
		if (parse_ip4(s_or(json_at(addrs, i), "address", ""), &ip) == 0 &&
		    (ip & plen_to_mask(n->plen)) == n->net) {
			fmt_ip4(out, ip);
			return;
		}
	}
}

static void plan_services(struct plan *p, struct pnode *nd, const struct json *h)
{
	struct json *sv = json_get_arr(h, "services");
	for (size_t i = 0; i < json_len(sv); i++) {
		struct json *s = json_at(sv, i);
		struct json *port = json_get(s, "port");
		const char *nm = s_or(s, "name", "?");
		if (conf(s) < p->minc) {
			plan_limit(p, "%s: service %s not reproduced (confidence %.2f)", nd->name, nm, conf(s));
			continue;
		}
		if (!port || port->t != J_NUM || port->n < 1 || port->n > 65535 ||
		    strcmp(s_or(s, "proto", "tcp"), "tcp")) {
			plan_limit(p, "%s: service %s has no TCP port to listen on; not reproduced", nd->name, nm);
			continue;
		}
		if (nd->nsvc < PLAN_MAXSVC) {
			struct psvc *x = &nd->svc[nd->nsvc++];
			x->port = (int)port->n;
			snprintf(x->name, sizeof(x->name), "%s", nm);
			plan_limit(p, "%s: service %s on tcp/%d is an empty listener (%s), not the real "
				      "application; its announcements (mDNS, SSDP, NetBIOS) are not replayed",
				   nd->name, nm, x->port, x->port == 80 || x->port == 8080 || x->port == 8008 ||
				   x->port == 5000 || x->port == 631 || x->port == 8000 ? "a page with the node's name" : "nc");
		}
	}
}

static void plan_router(struct plan *p, struct pnode *nd, const struct json *h)
{
	struct json *roles = json_get_arr(h, "roles");
	for (size_t i = 0; i < json_len(roles); i++) {
		struct json *r = json_at(roles, i);
		if (strcmp(s_or(r, "role", ""), "router") || conf(r) < p->minc)
			continue;
		struct json *cfg = json_get_obj(r, "config");
		if (!cfg)
			continue;
		const char *rid = json_get_str(cfg, "router_id");
		if (rid)
			snprintf(nd->router_id, sizeof(nd->router_id), "%s", rid);
		struct json *os = json_get_obj(cfg, "ospf");
		if (os) {
			nd->ospf = 1;
			snprintf(nd->ospf_area, sizeof(nd->ospf_area), "%s", s_or(os, "area", "0.0.0.0"));
			nd->ospf_hello = (int)fmin(fmax(json_get_num(os, "hello_interval", 10), 1), 65535);
			nd->ospf_dead = (int)fmin(fmax(json_get_num(os, "dead_interval", 40), 1), 65535);
		}
		struct json *rp = json_get_obj(cfg, "rip");
		if (rp) {
			nd->rip = 1;
			nd->rip_version = json_get_num(rp, "version", 2) == 1 ? 1 : 2;
			struct json *routes = json_get_arr(rp, "routes");
			for (size_t k = 0; k < json_len(routes); k++) {
				const char *pfx = s_or(json_at(routes, k), "prefix", "");
				uint32_t net;
				int plen;
				if (parse_cidr4(pfx, &net, &plen) == 0 && !net_of_ip(p, net) &&
				    nd->nremote < PLAN_MAXIF) {
					snprintf(nd->remote[nd->nremote++], sizeof(nd->remote[0]), "%s", pfx);
				}
			}
		}
	}
}

static void plan_vrrp(struct plan *p, const struct json *m)
{
	struct json *ents = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *e = json_at(ents, i);
		if (strcmp(s_or(e, "type", ""), "vrrp_group"))
			continue;
		int vrid = (int)fmin(fmax(json_get_num(e, "vrid", 0), 0), 255);
		if (conf(e) < p->minc || vrid < 1) {
			plan_limit(p, "VRRP group %d not reproduced (confidence %.2f)", vrid, conf(e));
			continue;
		}
		struct json *va = json_get_arr(e, "virtual_addresses");
		const char *vip = json_len(va) ? json_at(va, 0)->s : NULL;
		uint32_t vipn;
		if (!vip || parse_ip4(vip, &vipn) != 0)
			continue;
		struct pnet *n = net_of_ip(p, vipn);
		struct json *mem = json_get_arr(e, "members");
		int placed = 0;
		for (size_t k = 0; k < json_len(mem); k++) {
			struct json *mo = json_at(mem, k);
			const char *hid = s_or(mo, "host", "");
			for (size_t q = 0; q < p->nodes.n; q++) {
				struct pnode *nd = &p->nodes.v[q];
				if (strcmp(nd->entity_id, hid) || nd->kind != PN_ROUTER || !n)
					continue;
				struct pif *f = if_on_seg(nd, n->seg);
				if (!f || nd->nvrrp >= 4)
					continue;
				struct pvrrp *v = &nd->vrrp[nd->nvrrp++];
				v->vrid = vrid;
				v->prio = (int)fmin(fmax(json_get_num(mo, "priority", 100), 1), 254);
				v->ifi = (int)(f - nd->ifs);
				v->plen = n->plen;
				snprintf(v->vip, sizeof(v->vip), "%s", vip);
				placed = 1;
			}
		}
		if (placed)
			plan_limit(p, "VRRP group %d (%s) is configured in FRR vrrpd on the observed members; "
				      "backups that never advertised are not known",
				   vrid, vip);
		else
			plan_limit(p, "VRRP group %d (%s): no member router reproduced", vrid, vip);
	}
}

static uint32_t free_addr(const struct plan *p, const struct pnet *n)
{
	uint32_t bcast = n->net | ~plen_to_mask(n->plen);
	for (uint32_t ip = bcast - 1; ip > n->net; ip--) {
		int used = 0;
		char a[16];
		fmt_ip4(a, ip);
		for (size_t i = 0; i < p->nodes.n && !used; i++)
			for (int k = 0; k < p->nodes.v[i].nif; k++)
				if (!strcmp(p->nodes.v[i].ifs[k].addr, a))
					used = 1;
		for (size_t i = 0; i < p->used.n && !used; i++)
			if (p->used.v[i] == ip)
				used = 1;
		if (!used)
			return ip;
	}
	return 0;
}

static void plan_dhcp_role(struct plan *p, const struct json *h, const struct json *role)
{
	const char *sid = json_get_str(role, "subnet");
	struct pnet *n = sid ? net_find(p, sid) : NULL;
	struct json *cfg = json_get_obj(role, "config");
	if (!n || !cfg) {
		plan_limit(p, "DHCP server %s: subnet not reproduced", s_or(h, "id", "?"));
		return;
	}
	/* the server's own node, unless it is a router (FRR runs there) */
	struct pnode *srv = NULL;
	for (size_t q = 0; q < p->nodes.n; q++)
		if (!strcmp(p->nodes.v[q].entity_id, s_or(h, "id", "")))
			srv = &p->nodes.v[q];
	struct pnode *d;
	if (srv && srv->kind == PN_HOST && if_on_seg(srv, n->seg)) {
		d = srv;
		d->kind = PN_DHCP;
	} else {
		d = node_new(p, PN_DHCP);
		char nm[40];
		snprintf(nm, sizeof(nm), "dhcp-%zu", p->ndhcp + 1);
		node_name(p, d, nm, "dhcp");
		struct pif *f = if_add(d, &p->segs.v[n->seg], n->seg);
		uint32_t ip = free_addr(p, n);
		if (!f || !ip) {
			p->nodes.n--;
			plan_limit(p, "DHCP server for %s: no free address for the dnsmasq node", n->cidr);
			return;
		}
		fmt_ip4(f->addr, ip);
		f->plen = n->plen;
		plan_limit(p, "the DHCP/DNS service of %s is reproduced by a separate dnsmasq node "
			      "%s at %s (the original runs on a router)",
			   s_or(h, "id", "?"), d->name, f->addr);
	}
	p->ndhcp++;
	d->dhcp_net = (int)(n - p->nets.v);
	d->dhcp_cfg = cfg;
	d->dns = 1;
}

static void plan_dhcp(struct plan *p, const struct json *m)
{
	struct json *ents = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *h = json_at(ents, i);
		if (strcmp(s_or(h, "type", ""), "host"))
			continue;
		/* one dnsmasq per served subnet: a router may serve several VLANs */
		struct json *roles = json_get_arr(h, "roles");
		for (size_t r = 0; r < json_len(roles); r++) {
			const struct json *role = json_at(roles, r);
			if (strcmp(s_or(role, "role", ""), "dhcp_server") || conf(role) < p->minc)
				continue;
			plan_dhcp_role(p, h, role);
		}
	}
}

static struct pnode *node_for_entity(struct plan *p, const char *id)
{
	for (size_t i = 0; i < p->nodes.n; i++)
		if (!strcmp(p->nodes.v[i].entity_id, id))
			return &p->nodes.v[i];
	return NULL;
}

int plan_build(struct plan *p, const struct json *m, const struct export_opts *o)
{
	memset(p, 0, sizeof(*p));
	p->model = m;
	p->minc = o->min_conf;
	snprintf(p->lab, sizeof(p->lab), "%s", o->name);
	p->redacted = json_get_bool(m, "redacted", 0);
	plan_nets(p, m);
	if (!p->nets.n) {
		nm_err("the model has no local IPv4 subnet at confidence >= %.2f: nothing to build", p->minc);
		return -1;
	}
	struct json *ents = json_get_arr(m, "entities");
	/* hosts and routers */
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *h = json_at(ents, i);
		if (strcmp(s_or(h, "type", ""), "host"))
			continue;
		const char *id = s_or(h, "id", "?");
		if (strcmp(s_or(h, "location", ""), "local")) {
			p->remote_hosts++;
			continue;
		}
		if (json_get_bool(h, "virtual", 0))
			continue; /* VRRP virtual MAC: reproduced by vrrpd */
		if (conf(h) < p->minc) {
			plan_limit(p, "host %s not reproduced (confidence %.2f)", id, conf(h));
			continue;
		}
		int router = has_role(h, "gateway", p->minc, NULL) || has_role(h, "router", p->minc, NULL);
		struct pnode *nd = node_new(p, router ? PN_ROUTER : PN_HOST);
		snprintf(nd->entity_id, sizeof(nd->entity_id), "%s", id);
		nd->entity = h;
		char fb[40];
		struct json *addrs = json_get_arr(h, "addresses");
		const char *a0 = json_len(addrs) ? s_or(json_at(addrs, 0), "address", "") : "";
		const char *lastdot = strrchr(a0, '.');
		snprintf(fb, sizeof(fb), "%s-%s", router ? "router" : "host",
			 lastdot ? lastdot + 1 : "x");
		const char *bn = best_name(h, p->minc);
		node_name(p, nd, bn, fb);
		if (bn)
			snprintf(nd->hostname, sizeof(nd->hostname), "%s", bn);
		node_addresses(p, nd, h, p->minc);
		if (!nd->nif) {
			plan_limit(p, "host %s has no address on a reproduced subnet; not built", id);
			p->nodes.n--;
			continue;
		}
		struct json *ad = json_get_obj(h, "addressing");
		nd->dhcp_client = ad && !strcmp(s_or(ad, "method", ""), "dhcp") && conf(ad) >= p->minc;
		plan_services(p, nd, h);
		if (router)
			plan_router(p, nd, h);
		struct json *os = json_get_obj(h, "os");
		if (os && conf(os) >= 0.2)
			plan_limit(p, "%s: operating system guess \"%s\" (%.2f) is not reproduced; every host "
				      "is Alpine Linux",
				   nd->name, s_or(os, "guess", "?"), conf(os));
	}
	/* default routes for hosts: the subnet's gateway */
	for (size_t i = 0; i < p->nodes.n; i++) {
		struct pnode *nd = &p->nodes.v[i];
		if (nd->kind == PN_ROUTER || nd->dhcp_client)
			continue;
		for (int k = 0; k < nd->nif && !nd->gw[0]; k++) {
			uint32_t ip;
			if (parse_ip4(nd->ifs[k].addr, &ip) != 0)
				continue;
			struct pnet *n = net_of_ip(p, ip);
			if (n)
				gateway_ip(m, n, nd->gw);
		}
	}
	plan_vrrp(p, m);
	/* addresses referenced but not built stay reserved (DHCP pools, VIPs) */
	for (size_t i = 0; i < p->nodes.n; i++)
		for (int k = 0; k < p->nodes.v[i].nvrrp; k++) {
			uint32_t ip;
			if (parse_ip4(p->nodes.v[i].vrrp[k].vip, &ip) == 0)
				VEC_PUSH(p->used, ip);
		}
	plan_dhcp(p, m);
	/* the Internet: one stub node behind the first gateway */
	for (size_t i = 0; i < p->nodes.n && !p->uplink; i++) {
		struct pnode *nd = &p->nodes.v[i];
		if (nd->kind == PN_ROUTER && has_role(nd->entity, "gateway", p->minc, NULL)) {
			p->uplink = (int)i + 1;
			snprintf(nd->wan_if, sizeof(nd->wan_if), "eth%d", (nd->nif + 1) % 100);
		}
	}
	if (p->uplink) {
		/* remote hosts the LAN talked to become addresses of the stub */
		for (size_t i = 0; i < json_len(ents) && p->ninet < PLAN_MAXINET; i++) {
			struct json *h = json_at(ents, i);
			if (strcmp(s_or(h, "type", ""), "host") || strcmp(s_or(h, "location", ""), "remote") ||
			    conf(h) < p->minc)
				continue;
			struct json *addrs = json_get_arr(h, "addresses");
			uint32_t ip;
			const char *a = json_len(addrs) ? s_or(json_at(addrs, 0), "address", "") : "";
			if (parse_ip4(a, &ip) != 0 || net_of_ip(p, ip) || ip4_is_special(ip))
				continue;
			snprintf(p->inet[p->ninet++], sizeof(p->inet[0]), "%s", a);
		}
		plan_limit(p, "the Internet is a single stub node (\"internet\") holding the %d remote "
			      "address(es) the LAN was seen using; NAT is replaced by plain routing, and "
			      "every name outside the local domain resolves to the stub (198.18.0.2)",
			   p->ninet);
	} else {
		plan_limit(p, "no gateway at confidence >= %.2f: the lab has no uplink", p->minc);
	}
	if (p->remote_hosts)
		plan_limit(p, "%d remote host(s) (beyond a router) are not built as nodes", p->remote_hosts);
	/* switches: one bridge per segment */
	int nsw = 0, unseen = 0;
	for (size_t i = 0; i < json_len(ents); i++) {
		struct json *e = json_at(ents, i);
		if (!strcmp(s_or(e, "type", ""), "switch")) {
			nsw++;
			if (!json_get_bool(e, "seen", 0))
				unseen++;
		}
	}
	plan_limit(p, "each L2 segment is one Linux bridge: the %d switch(es) in the model%s are "
		      "flattened, and so are any switches that never announced themselves",
		   nsw, unseen ? " (some only inferred)" : "");
	if (p->segs.n > 1)
		plan_limit(p, "VLANs are separate bridges (no 802.1Q trunk); a router with legs in several "
			      "VLANs gets one interface per VLAN");
	const char *vis = s_or(json_get_obj(m, "observer"), "visibility", "unknown");
	if (!strcmp(vis, "switched"))
		plan_limit(p, "the capture was made on a switched port: hosts that never sent broadcast or "
			      "multicast traffic, and unicast-only services, are missing");
	(void)node_for_entity;
	return 0;
}

void plan_free(struct plan *p)
{
	for (size_t i = 0; i < p->limits.n; i++)
		free(p->limits.v[i]);
	VEC_FREE(p->limits);
	VEC_FREE(p->segs);
	VEC_FREE(p->nets);
	VEC_FREE(p->nodes);
	VEC_FREE(p->used);
}

/* ---------------------------------------------------- configuration --- */

static void frr_conf(const struct plan *p, const struct pnode *nd, struct sb *b)
{
	sb_printf(b, "frr version 8.4\nfrr defaults traditional\nhostname %s\nlog stdout\n"
		     "ip forwarding\nservice integrated-vtysh-config\n!\n",
		  nd->name);
	for (int i = 0; i < nd->nif; i++) {
		sb_printf(b, "interface %s\n ip address %s/%d\n", nd->ifs[i].name, nd->ifs[i].addr, nd->ifs[i].plen);
		if (nd->ospf)
			sb_printf(b, " ip ospf hello-interval %d\n ip ospf dead-interval %d\n", nd->ospf_hello,
				  nd->ospf_dead);
		for (int k = 0; k < nd->nvrrp; k++) {
			const struct pvrrp *v = &nd->vrrp[k];
			if (v->ifi != i)
				continue;
			sb_printf(b, " vrrp %d version 2\n vrrp %d priority %d\n vrrp %d ip %s\n", v->vrid,
				  v->vrid, v->prio, v->vrid, v->vip);
		}
		sb_puts(b, "!\n");
	}
	if (nd->wan_if[0])
		sb_printf(b, "interface %s\n ip address 198.18.0.1/30\n!\nip route 0.0.0.0/0 198.18.0.2\n!\n",
			  nd->wan_if);
	if (nd->ospf) {
		sb_puts(b, "router ospf\n");
		if (nd->router_id[0])
			sb_printf(b, " ospf router-id %s\n", nd->router_id);
		for (int i = 0; i < nd->nif; i++) {
			uint32_t ip;
			if (parse_ip4(nd->ifs[i].addr, &ip) != 0)
				continue;
			char net[16];
			fmt_ip4(net, ip & plen_to_mask(nd->ifs[i].plen));
			sb_printf(b, " network %s/%d area %s\n", net, nd->ifs[i].plen, nd->ospf_area);
		}
		for (int i = 0; i < nd->nremote; i++) {
			char net[20];
			snprintf(net, sizeof(net), "%s", nd->remote[i]);
			sb_printf(b, " network %s area %s\n", net, nd->ospf_area);
		}
		if (nd->wan_if[0])
			sb_puts(b, " default-information originate\n");
		sb_puts(b, "!\n");
	}
	if (nd->rip) {
		sb_printf(b, "router rip\n version %d\n", nd->rip_version);
		for (int i = 0; i < nd->nif; i++)
			sb_printf(b, " network %s\n", nd->ifs[i].name);
		sb_puts(b, " redistribute connected\n!\n");
	}
	for (int i = 0; i < nd->nremote; i++)
		sb_printf(b, "! remote prefix %s, announced by this router, is the stub interface stub%d\n",
			  nd->remote[i], i);
	sb_puts(b, "line vty\n!\n");
	(void)p;
}

static void frr_daemons(const struct pnode *nd, struct sb *b)
{
	sb_printf(b, "zebra=yes\nbgpd=no\nospfd=%s\nospf6d=no\nripd=%s\nripngd=no\nisisd=no\n"
		     "pimd=no\nldpd=no\nnhrpd=no\neigrpd=no\nbabeld=no\nsharpd=no\npbrd=no\n"
		     "bfdd=no\nfabricd=no\nvrrpd=%s\npathd=no\n"
		     "vtysh_enable=yes\nzebra_options=\"  -A 127.0.0.1 -s 90000000\"\n"
		     "ospfd_options=\"  -A 127.0.0.1\"\nripd_options=\"   -A 127.0.0.1\"\n"
		     "vrrpd_options=\"  -A 127.0.0.1\"\n",
		  nd->ospf ? "yes" : "no", nd->rip ? "yes" : "no", nd->nvrrp ? "yes" : "no");
}

static int is_http_port(int port)
{
	return port == 80 || port == 8080 || port == 8008 || port == 5000 || port == 631 || port == 8000;
}

/* nm_http PORT TEXT: a minimal web server. busybox httpd when the image has
   it, else a loop answering every request with TEXT through busybox nc
   (Alpine's busybox has nc but no httpd). */
static void http_helper(struct sb *b)
{
	sb_puts(b, "nm_http() {\n"
		   "\tif command -v httpd >/dev/null 2>&1; then\n"
		   "\t\tmkdir -p /srv/www/$1 && echo \"$2\" > /srv/www/$1/index.html\n"
		   "\t\thttpd -p \"$1\" -h /srv/www/$1\n"
		   "\telse\n"
		   "\t\tsetsid sh -c 'while :; do printf \"HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\n"
		   "Content-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s\\n\" $((${#2} + 1)) \"$2\" "
		   "| nc -l -p \"$1\" >/dev/null 2>&1; done' nm_http \"$1\" \"$2\" >/dev/null 2>&1 </dev/null &\n"
		   "\tfi\n}\n");
}

/* POSIX sh run once inside the node after it starts */
void plan_start_script(const struct plan *p, const struct pnode *nd, struct sb *b)
{
	sb_printf(b, "#!/bin/sh\n# %s: generated by netmirror from an observed network.\n"
		     "# Configures the data interfaces and starts the emulated services.\n",
		  nd->name);
	if (nd->nsvc)
		http_helper(b);
	(void)p;
	for (int i = 0; i < nd->nif; i++) {
		const struct pif *f = &nd->ifs[i];
		if (f->mac[0])
			sb_printf(b, "ip link set %s address %s\n", f->name, f->mac);
		sb_printf(b, "ip link set %s up\n", f->name);
	}
	if (nd->kind == PN_ROUTER) {
		for (int k = 0; k < nd->nvrrp; k++) {
			const struct pvrrp *v = &nd->vrrp[k];
			/* the VIP as /32: with its real prefix length the macvlan
			   gets a second connected route that hides the parent's */
			sb_printf(b,
				  "ip link add vrrp4-%d-%d link %s type macvlan mode bridge\n"
				  "ip link set vrrp4-%d-%d addrgenmode random 2>/dev/null || true\n"
				  "ip link set vrrp4-%d-%d address 00:00:5e:00:01:%02x\n"
				  "ip addr add %s/32 dev vrrp4-%d-%d\nip link set vrrp4-%d-%d up\n",
				  v->ifi + 1, v->vrid, nd->ifs[v->ifi].name, v->ifi + 1, v->vrid, v->ifi + 1, v->vrid,
				  v->vrid, v->vip, v->ifi + 1, v->vrid, v->ifi + 1, v->vrid);
		}
		if (nd->wan_if[0])
			sb_printf(b, "ip link set %s up\n", nd->wan_if);
		for (int k = 0; k < nd->nremote; k++) {
			uint32_t net;
			int plen;
			if (parse_cidr4(nd->remote[k], &net, &plen) != 0 || plen > 30)
				continue;
			char a[16];
			fmt_ip4(a, net + 1);
			/* without the dummy module, the loopback carries the prefix */
			sb_printf(b, "if ip link add stub%d type dummy 2>/dev/null; then\n"
				     "\tip addr add %s/%d dev stub%d\n\tip link set stub%d up\n"
				     "else\n\tip addr add %s/%d dev lo\nfi\n",
				  k, a, plen, k, k, a, plen);
		}
		sb_puts(b, "sysctl -qw net.ipv4.ip_forward=1 2>/dev/null || true\n");
		if (nd->wan_if[0])
			/* the management network's default route would shadow the
			   uplink's static route from frr.conf (kernel routes win) */
			sb_puts(b, "ip route del default dev eth0 2>/dev/null || true\n");
		/* interfaces appear after FRR started, and a daemon that
		   watchfrr restarted has lost its configuration: wait for
		   every daemon, then (re)apply frr.conf, which is idempotent */
		sb_puts(b, "i=0\nwhile [ $i -lt 60 ] && ! vtysh -c 'show daemons' 2>/dev/null | grep -q zebra; do\n"
			   "\tsleep 1; i=$((i + 1))\ndone\n"
			   "sleep 2\nvtysh -b >/dev/null 2>&1 || vtysh -f /etc/frr/frr.conf >/dev/null 2>&1 || true\n");
		return; /* addresses and routing are in frr.conf */
	}
	if (nd->dhcp_client) {
		const struct pif *f = &nd->ifs[0];
		sb_printf(b, "ip addr flush dev %s\n", f->name);
		sb_printf(b, "udhcpc -i %s -b -t 20 -T 2 -A 3 -x hostname:%s -s /etc/netmirror/udhcpc.sh\n", f->name,
			  nd->hostname[0] ? nd->hostname : nd->name);
	} else {
		for (int i = 0; i < nd->nif; i++)
			sb_printf(b, "ip addr add %s/%d dev %s\n", nd->ifs[i].addr, nd->ifs[i].plen, nd->ifs[i].name);
		if (nd->gw[0])
			sb_printf(b, "ip route replace default via %s\n", nd->gw);
	}
	if (nd->kind == PN_DHCP)
		sb_puts(b, "command -v dnsmasq >/dev/null 2>&1 || apk add --no-cache dnsmasq\n"
			   "dnsmasq --conf-file=/etc/netmirror/dnsmasq.conf\n");
	for (int i = 0; i < nd->nsvc; i++) {
		const struct psvc *s = &nd->svc[i];
		if (is_http_port(s->port))
			sb_printf(b, "nm_http %d '%s'\n", s->port, nd->name);
		else
			sb_printf(b, "setsid sh -c 'while :; do nc -l -p %d </dev/null >/dev/null 2>&1; done' "
				     ">/dev/null 2>&1 </dev/null &\n",
				  s->port);
	}
}

void plan_udhcpc_script(struct sb *b)
{
	sb_puts(b, "#!/bin/sh\n# udhcpc event script (busybox)\n"
		   "case \"$1\" in\n"
		   "deconfig) ip addr flush dev \"$interface\"; ip link set \"$interface\" up ;;\n"
		   "bound|renew)\n"
		   "\tip addr flush dev \"$interface\"\n"
		   "\tip addr add \"$ip/$mask\" dev \"$interface\"\n"
		   "\t[ -n \"$router\" ] && ip route replace default via \"${router%% *}\" dev \"$interface\"\n"
		   "\t: > /etc/resolv.conf\n"
		   "\tfor d in $dns; do echo \"nameserver $d\" >> /etc/resolv.conf; done\n"
		   "\t[ -n \"$domain\" ] && echo \"search $domain\" >> /etc/resolv.conf\n"
		   "\t;;\nesac\nexit 0\n");
}

void plan_dnsmasq_conf(const struct plan *p, const struct pnode *nd, struct sb *b)
{
	const struct pnet *n = &p->nets.v[nd->dhcp_net];
	const struct json *cfg = nd->dhcp_cfg;
	const struct pif *f = if_on_seg((struct pnode *)nd, n->seg);
	char mask[16], lo[16], hi[16];
	fmt_ip4(mask, plen_to_mask(n->plen));
	uint32_t a, z;
	const char *los = json_get_str(cfg, "addresses_seen_low"), *his = json_get_str(cfg, "addresses_seen_high");
	if (!los || !his || parse_ip4(los, &a) != 0 || parse_ip4(his, &z) != 0 || a > z ||
	    (a & plen_to_mask(n->plen)) != n->net || (z & plen_to_mask(n->plen)) != n->net) {
		uint32_t bc = n->net | ~plen_to_mask(n->plen);
		a = n->net + (bc - n->net) / 2;
		z = bc - 2;
	}
	fmt_ip4(lo, a);
	fmt_ip4(hi, z);
	double lt = json_get_num(cfg, "lease_time", 43200);
	if (lt < 120 || lt > 31536000)
		lt = 43200;
	sb_printf(b, "# dnsmasq: DHCP and DNS for %s, replaying what was observed.\n"
		     "interface=%s\nbind-interfaces\nexcept-interface=lo\nno-resolv\nno-hosts\n"
		     "log-dhcp\nlog-facility=/var/log/dnsmasq.log\ndhcp-authoritative\n",
		  n->cidr, f ? f->name : "eth1");
	sb_printf(b, "# observed addresses ran from %s to %s\ndhcp-range=%s,%s,%s,%.0f\n", lo, hi, lo, hi, mask, lt);
	char gw[16];
	gateway_ip(p->model, n, gw);
	struct json *routers = json_get_arr(cfg, "routers");
	if (json_len(routers))
		sb_printf(b, "dhcp-option=option:router,%s\n", json_at(routers, 0)->s);
	else if (gw[0])
		sb_printf(b, "dhcp-option=option:router,%s\n", gw);
	struct json *dns = json_get_arr(cfg, "dns_servers");
	sb_puts(b, "# DNS: this node answers for the observed names (originally:");
	for (size_t i = 0; i < json_len(dns); i++)
		sb_printf(b, " %s", json_at(dns, i)->s);
	sb_printf(b, ")\ndhcp-option=option:dns-server,%s\n", f ? f->addr : "0.0.0.0");
	const char *dom = json_get_str(cfg, "domain");
	if (dom && dom[0] && strspn(dom, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") == strlen(dom))
		sb_printf(b, "domain=%s\nlocal=/%s/\n", dom, dom);
	if (p->uplink)
		sb_puts(b, "# names outside the lab all lead to the internet stub\naddress=/#/198.18.0.2\n");
	/* nothing is forwarded: answer every query here (NODATA for AAAA
	   rather than REFUSED, which makes musl's resolver give up) */
	sb_puts(b, "local=/#/\n");
	struct json *leases = json_get_arr(cfg, "leases");
	for (size_t i = 0; i < json_len(leases); i++) {
		struct json *l = json_at(leases, i);
		uint8_t mac[6];
		uint32_t ip;
		if (parse_mac(s_or(l, "mac", ""), mac) == 0 && parse_ip4(s_or(l, "address", ""), &ip) == 0)
			sb_printf(b, "dhcp-host=%s,%s\n", s_or(l, "mac", ""), s_or(l, "address", ""));
	}
	/* names of every reproduced host */
	for (size_t i = 0; i < p->nodes.n; i++) {
		const struct pnode *x = &p->nodes.v[i];
		if (!x->hostname[0])
			continue;
		for (int k = 0; k < x->nif; k++) {
			if (!x->ifs[k].addr[0])
				continue;
			char hn[64];
			clean_name(hn, sizeof(hn), x->hostname);
			if (hn[0])
				sb_printf(b, "host-record=%s,%s\n", hn, x->ifs[k].addr);
			break;
		}
	}
}

void plan_inet_script(const struct plan *p, struct sb *b)
{
	sb_puts(b, "#!/bin/sh\n# internet: stub for everything beyond the gateway.\n"
		   "ip link set eth1 up\nip addr add 198.18.0.2/30 dev eth1\n");
	for (size_t i = 0; i < p->nets.n; i++)
		sb_printf(b, "ip route replace %s via 198.18.0.1\n", p->nets.v[i].cidr);
	for (int i = 0; i < p->ninet; i++)
		sb_printf(b, "ip addr add %s/32 dev lo\n", p->inet[i]);
	http_helper(b);
	sb_puts(b, "nm_http 80 internet\n");
}

void plan_frr_files(const struct plan *p, const struct pnode *nd, struct sb *conf, struct sb *daemons)
{
	frr_conf(p, nd, conf);
	frr_daemons(nd, daemons);
}

void plan_limitations(const struct plan *p, const char *format, struct sb *b)
{
	sb_printf(b, "# Limitations of this lab\n\n"
		     "Generated by netmirror (%s export, threshold %.2f). The lab is a reconstruction "
		     "from passively observed traffic: it reproduces what was deduced with enough "
		     "confidence, and nothing more. Read this before trusting it.\n\n",
		  format, p->minc);
	if (p->redacted)
		sb_puts(b, "The model was redacted: MAC addresses, names and public addresses are "
			   "pseudonyms.\n\n");
	sb_puts(b, "## What was not reproduced, or only approximately\n\n");
	for (size_t i = 0; i < p->limits.n; i++)
		sb_printf(b, "- %s\n", p->limits.v[i]);
	sb_puts(b, "\n## Never reproduced\n\n"
		   "- Operating systems, real applications and their configuration: hosts are Alpine "
		   "Linux containers, routers are FRR.\n"
		   "- Wi-Fi, link speeds, latency and loss.\n"
		   "- Firewall rules and NAT behaviour.\n"
		   "- Anything the observer could not see: unicast traffic between other hosts on a "
		   "switched port, devices that stayed silent during the capture.\n");
}
