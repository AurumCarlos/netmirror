/* `netmirror show`: human-readable summary and Graphviz export of a model. */
#include "show.h"
#include "util.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* A string member, or "" when it is absent or not a string: the model is
   read from a file and may be anything. */
static const char *gs(const struct json *o, const char *key)
{
	const char *v = json_get_str(o, key);
	return v ? v : "";
}

/* "host:aa:bb:..." -> "aa:bb:..." */
static const char *strip_host(const char *id)
{
	return strncmp(id, "host:", 5) ? id : id + 5;
}

static const struct {
	const char *kind;
	const char *label;
} short_labels[] = {
	{ "dhcp_mask", "DHCP option 1" },     { "arp_span", "ARP" },
	{ "bcast_dst", "broadcast" },         { "ra_prefix", "IPv6 RA prefix" },
	{ "ospf_mask", "OSPF hello mask" },   { "rip_route", "RIP route" },
	{ "dhcp_router", "DHCP opt 3" },      { "ra_router", "IPv6 RA" },
	{ "vrrp_vip", "VRRP VIP" },           { "dhcp_dns", "DHCP opt 6" },
	{ "dns_response", "DNS responses" },  { "ra_rdnss", "RA RDNSS" },
	{ "dhcp_offer", "DHCPOFFER" },        { "dhcp_ack", "DHCPACK" },
	{ "stp_bpdu", "STP BPDU" },           { "stp_tcn", "STP TCN" },
	{ "stp_root", "STP BPDU root id" },   { "lldp_chassis", "LLDP" },
	{ "cdp_device", "CDP" },              { "ospf_hello", "OSPF" },
	{ "ospf_neighbor", "OSPF neighbor list" }, { "rip_response", "RIP" },
	{ "vrrp_advert", "VRRP" },            { "lldp_router_cap", "LLDP caps" },
	{ "dhcp_hostname", "DHCP" },          { "dhcp_fqdn", "DHCP FQDN" },
	{ "mdns_a", "mDNS" },                 { "nbns_reg", "NetBIOS" },
	{ "llmnr_resp", "LLMNR" },            { "dns_a", "DNS" },
	{ "dns_ptr", "DNS PTR" },             { "lldp_sysname", "LLDP" },
	{ "cdp_devid", "CDP" },               { "dnssd_srv", "DNS-SD" },
	{ "ssdp_notify", "SSDP" },            { "tcp_synack", "TCP" },
	{ "nbns_server", "NetBIOS" },         { "dot1q_tag", "802.1Q" },
	{ "gateway_mac_mismatch", "MAC mismatch!" }, { "dhcp_relayed", "relayed" },
	{ "arp_conflict", "ARP conflict!" },
};

static const char *short_label(const char *kind)
{
	for (size_t i = 0; i < ARRAY_LEN(short_labels); i++)
		if (!strcmp(short_labels[i].kind, kind))
			return short_labels[i].label;
	return kind;
}

/* "(DHCP opt 3, 92% off-subnet traffic)" from an evidence array */
static void ev_summary(struct sb *b, const struct json *ev)
{
	int n = 0;
	char seen[16][64];
	int ns = 0;
	sb_putc(b, '(');
	for (size_t i = 0; i < json_len(ev); i++) {
		const struct json *e = json_at(ev, i);
		const char *kind = json_get_str(e, "kind");
		const char *detail = json_get_str(e, "detail");
		if (!kind)
			continue;
		char lab[64];
		if ((!strcmp(kind, "offlink_dst_mac") || !strcmp(kind, "offlink_src_mac")) && detail) {
			snprintf(lab, sizeof(lab), "%d%% off-subnet traffic", atoi(detail));
		} else {
			snprintf(lab, sizeof(lab), "%s", short_label(kind));
		}
		int dup = 0;
		for (int k = 0; k < ns; k++)
			if (!strcmp(seen[k], lab))
				dup = 1;
		if (dup)
			continue;
		if (ns < 16)
			snprintf(seen[ns++], sizeof(seen[0]), "%s", lab);
		if (n++)
			sb_puts(b, ", ");
		sb_puts(b, lab);
		if (n >= 3)
			break;
	}
	sb_putc(b, ')');
}

static int visible_len(const char *s)
{
	int n = 0;
	for (const unsigned char *u = (const unsigned char *)s; *u; u++)
		if ((*u & 0xc0) != 0x80)
			n++;
	return n;
}

/* Prints a row padded so that the confidence lands in a fixed column. */
static void row(FILE *f, const char *text, double conf)
{
	int len = visible_len(text);
	int pad = 78 - len;
	if (pad < 2)
		pad = 2;
	fprintf(f, "%s%*s%.2f\n", text, pad, "", conf);
}

static const struct json *find_entity(const struct json *ents, const char *id)
{
	for (size_t i = 0; i < json_len(ents); i++)
		if (id && !strcmp(gs(json_at(ents, i), "id"), id))
			return json_at(ents, i);
	return NULL;
}

static const char *first_name(const struct json *h)
{
	const struct json *n = json_at(json_get_arr(h, "names"), 0);
	return n ? json_get_str(n, "name") : NULL;
}

/* First IPv4 of host h inside subnet sid (or any IPv4 when sid is NULL). */
static const char *addr_in(const struct json *h, const char *sid)
{
	const struct json *a = json_get_arr(h, "addresses");
	for (size_t i = 0; i < json_len(a); i++) {
		const struct json *x = json_at(a, i);
		const char *s = json_get_str(x, "subnet");
		if (strcmp(gs(x, "family"), "ipv4"))
			continue;
		if (!sid || (s && !strcmp(s, sid)))
			return json_get_str(x, "address");
	}
	return NULL;
}

static void services_str(struct sb *b, const struct json *h, double minc)
{
	const struct json *sv = json_get_arr(h, "services");
	int n = 0;
	for (size_t i = 0; i < json_len(sv) && n < 6; i++) {
		const struct json *s = json_at(sv, i);
		if (json_get_num(s, "confidence", 0) < minc)
			continue;
		const char *name = json_get_str(s, "name");
		if (!name)
			continue;
		sb_puts(b, n++ ? ", " : "services: ");
		sb_puts(b, name);
	}
	if (n) {
		/* label the strongest source */
		const struct json *ev = json_get_arr(json_at(sv, 0), "evidence");
		const char *k = json_get_str(json_at(ev, 0), "kind");
		if (k)
			sb_printf(b, " (%s)", short_label(k));
	}
}

static void host_rows(FILE *f, const struct json *h, const char *sid, double minc)
{
	const char *ip = addr_in(h, sid);
	if (!ip)
		ip = addr_in(h, NULL);
	const char *mac = json_get_str(h, "mac");
	const char *name = first_name(h);
	const struct json *roles = json_get_arr(h, "roles");
	int printed_role = 0;
	static const char *const order[] = { "gateway", "router", "dhcp_server", "dns_server" };
	static const char *const label[] = { "gateway", "router", "dhcp", "dns" };
	for (size_t o = 0; o < ARRAY_LEN(order); o++) {
		for (size_t i = 0; i < json_len(roles); i++) {
			const struct json *r = json_at(roles, i);
			const char *role = json_get_str(r, "role");
			const char *rs = json_get_str(r, "subnet");
			double c = json_get_num(r, "confidence", 0);
			if (!role || strcmp(role, order[o]) || c < minc)
				continue;
			if (rs && sid && strcmp(rs, sid))
				continue;
			struct sb b;
			sb_init(&b);
			sb_printf(&b, "  %-9s %-15s ", label[o], ip ? ip : "-");
			if (!printed_role) {
				if (!strcmp(gs(h, "location"), "remote"))
					sb_printf(&b, "%-17s ", "(remote)");
				else
					sb_printf(&b, "%-17s ", mac ? mac : "-");
				if (name)
					sb_printf(&b, "\"%s\"  ", name);
			}
			ev_summary(&b, json_get_arr(r, "evidence"));
			row(f, sb_str(&b), c);
			sb_free(&b);
			printed_role = 1;
		}
	}
	double hc = json_get_num(h, "confidence", 0);
	if (printed_role && !json_len(json_get_arr(h, "services")))
		return;
	struct sb b;
	sb_init(&b);
	sb_printf(&b, "  %-9s %-15s ", printed_role ? "" : json_get_bool(h, "virtual", 0) ? "virtual" : "host",
		  ip ? ip : "-");
	if (!printed_role) {
		sb_printf(&b, "%-17s ", mac ? mac : "-");
		if (name)
			sb_printf(&b, "\"%s\"  ", name);
	}
	services_str(&b, h, minc);
	const struct json *os = json_get_obj(h, "os");
	if (os && json_get_num(os, "confidence", 0) >= minc && !printed_role)
		sb_printf(&b, "%s[%s?]", b.len && b.s[b.len - 1] != ' ' ? " " : "", gs(os, "guess"));
	row(f, sb_str(&b), hc);
	sb_free(&b);
}

static int host_in_subnet(const struct json *h, const char *sid)
{
	const struct json *a = json_get_arr(h, "addresses");
	for (size_t i = 0; i < json_len(a); i++) {
		const char *s = json_get_str(json_at(a, i), "subnet");
		if (s && !strcmp(s, sid))
			return 1;
	}
	return 0;
}

/* A remote host holding a role for a local subnet is already listed under
   that subnet (a DNS server beyond the gateway, for example). */
static int shown_with_subnet(const struct json *ents, const struct json *h, double minc)
{
	const struct json *roles = json_get_arr(h, "roles");
	for (size_t r = 0; r < json_len(roles); r++) {
		const struct json *x = json_at(roles, r);
		const struct json *s = find_entity(ents, json_get_str(x, "subnet"));
		if (s && json_get_num(x, "confidence", 0) >= minc && json_get_num(s, "confidence", 0) >= minc &&
		    strcmp(gs(s, "location"), "remote"))
			return 1;
	}
	return 0;
}

static const char *seg_of_host(const struct json *links, const char *hid)
{
	for (size_t i = 0; i < json_len(links); i++) {
		const struct json *l = json_at(links, i);
		if (!strcmp(gs(l, "kind"), "attached_to") && !strcmp(gs(l, "from"), hid))
			return json_get_str(l, "to");
	}
	return NULL;
}

int nm_show_text(FILE *f, const struct json *m, double minc)
{
	const struct json *ents = json_get_arr(m, "entities");
	const struct json *links = json_get_arr(m, "links");
	const struct json *cap = json_get_obj(m, "capture");
	const struct json *ob = json_get_obj(m, "observer");
	fprintf(f, "Capture: %.0f packets over %.0f s", json_get_num(cap, "packets", 0),
		json_get_num(cap, "duration_s", 0));
	if (ob && json_get_str(ob, "host")) {
		const struct json *oh = find_entity(ents, json_get_str(ob, "host"));
		const char *ip = oh ? addr_in(oh, NULL) : NULL;
		fprintf(f, ", observer %s%s%s (%s port)", strip_host(json_get_str(ob, "host")), ip ? " " : "",
			ip ? ip : "", json_get_str(ob, "visibility") ? json_get_str(ob, "visibility") : "?");
	}
	fputs("\n\n", f);

	size_t shown_hosts = 0;
	char shown_sw[64][160];
	int nshown_sw = 0;
	for (size_t i = 0; i < json_len(ents); i++) {
		const struct json *s = json_at(ents, i);
		if (strcmp(gs(s, "type"), "subnet"))
			continue;
		double sc = json_get_num(s, "confidence", 0);
		if (sc < minc)
			continue;
		const char *sid = gs(s, "id");
		int remote = !strcmp(gs(s, "location"), "remote");
		struct sb b;
		sb_init(&b);
		const struct json *vl = json_get(s, "vlan");
		sb_printf(&b, "%sSubnet %s", remote ? "Remote " : "", gs(s, "cidr"));
		if (vl && vl->t == J_NUM)
			sb_printf(&b, " vlan %.0f", vl->n);
		sb_puts(&b, "  (evidence: ");
		struct sb e;
		sb_init(&e);
		ev_summary(&e, json_get_arr(s, "evidence"));
		sb_putn(&b, e.s + 1, e.len - 2);
		sb_free(&e);
		sb_putc(&b, ')');
		row(f, sb_str(&b), sc);
		sb_free(&b);
		if (remote) {
			fputc('\n', f);
			continue;
		}
		/* role holders first, then the other members */
		for (int pass = 0; pass < 2; pass++) {
			for (size_t k = 0; k < json_len(ents); k++) {
				const struct json *h = json_at(ents, k);
				if (strcmp(gs(h, "type"), "host") ||
				    json_get_num(h, "confidence", 0) < minc)
					continue;
				int has_role = 0;
				const struct json *roles = json_get_arr(h, "roles");
				for (size_t r = 0; r < json_len(roles); r++) {
					const char *rs = json_get_str(json_at(roles, r), "subnet");
					if (rs && !strcmp(rs, sid) &&
					    json_get_num(json_at(roles, r), "confidence", 0) >= minc)
						has_role = 1;
				}
				int member = host_in_subnet(h, sid);
				if (pass == 0 && !has_role)
					continue;
				if (pass == 1 && (has_role || !member))
					continue;
				if (!strcmp(gs(h, "location"), "remote") && pass == 1)
					continue;
				host_rows(f, h, sid, minc);
				shown_hosts++;
			}
		}
		/* switches on the same segment */
		const char *seg = json_get_str(s, "segment");
		for (size_t k = 0; k < json_len(ents); k++) {
			const struct json *w = json_at(ents, k);
			if (strcmp(gs(w, "type"), "switch") || json_get_num(w, "confidence", 0) < minc)
				continue;
			int on_seg = 0;
			for (size_t q = 0; q < json_len(links); q++) {
				const struct json *l = json_at(links, q);
				if (!strcmp(gs(l, "kind"), "bridges") &&
				    !strcmp(gs(l, "from"), gs(w, "id")) && seg &&
				    !strcmp(gs(l, "to"), seg))
					on_seg = 1;
			}
			if (!on_seg)
				continue;
			int dup = 0;
			for (int q = 0; q < nshown_sw; q++)
				if (!strcmp(shown_sw[q], gs(w, "id")))
					dup = 1;
			if (dup)
				continue;
			if (nshown_sw < 64)
				snprintf(shown_sw[nshown_sw++], sizeof(shown_sw[0]), "%s", gs(w, "id"));
			int seen = json_get_bool(w, "seen", 0);
			sb_init(&b);
			const char *nm = json_get_str(w, "name");
			const char *kind = json_get_str(w, "kind");
			sb_printf(&b, "  %-9s ", seen ? (kind && !strcmp(kind, "access_point") ? "ap" : "switch")
						     : "switch?");
			if (!seen)
				sb_puts(&b, "unseen L2 device ");
			if (nm)
				sb_printf(&b, "\"%s\" ", nm);
			const char *bid = json_get_str(w, "bridge_id");
			if (bid)
				sb_printf(&b, "bridge %s ", bid);
			const char *same = json_get_str(w, "same_device_as");
			if (same)
				sb_printf(&b, "(in %s) ", strip_host(same));
			ev_summary(&b, json_get_arr(w, "evidence"));
			row(f, sb_str(&b), json_get_num(w, "confidence", 0));
			sb_free(&b);
		}
		fputc('\n', f);
	}

	/* hosts with no subnet (IPv6-only, link-local only, or unknown) */
	int header = 0;
	for (size_t k = 0; k < json_len(ents); k++) {
		const struct json *h = json_at(ents, k);
		if (strcmp(gs(h, "type"), "host") || json_get_num(h, "confidence", 0) < minc)
			continue;
		if (!strcmp(gs(h, "location"), "remote"))
			continue;
		const struct json *a = json_get_arr(h, "addresses");
		int any = 0;
		for (size_t i = 0; i < json_len(a); i++)
			if (json_get_str(json_at(a, i), "subnet"))
				any = 1;
		if (any)
			continue;
		if (!header) {
			fputs("Hosts outside any inferred IPv4 subnet\n", f);
			header = 1;
		}
		const char *seg = seg_of_host(links, gs(h, "id"));
		(void)seg;
		host_rows(f, h, NULL, minc);
	}
	if (header)
		fputc('\n', f);

	header = 0;
	for (size_t k = 0; k < json_len(ents); k++) {
		const struct json *h = json_at(ents, k);
		if (strcmp(gs(h, "type"), "host") || json_get_num(h, "confidence", 0) < minc ||
		    strcmp(gs(h, "location"), "remote"))
			continue;
		if (shown_with_subnet(ents, h, minc))
			continue;
		if (!header) {
			fputs("Remote hosts (beyond the gateway)\n", f);
			header = 1;
		}
		host_rows(f, h, NULL, minc);
	}
	if (header)
		fputc('\n', f);

	header = 0;
	for (size_t k = 0; k < json_len(ents); k++) {
		const struct json *e = json_at(ents, k);
		const char *t = gs(e, "type");
		double c = json_get_num(e, "confidence", 0);
		if (c < minc || (strcmp(t, "vlan") && strcmp(t, "router") && strcmp(t, "vrrp_group")))
			continue;
		if (!header) {
			fputs("Other entities\n", f);
			header = 1;
		}
		struct sb b;
		sb_init(&b);
		if (!strcmp(t, "vlan")) {
			sb_printf(&b, "  %-9s %-15.0f ", "vlan", json_get_num(e, "vid", 0));
		} else if (!strcmp(t, "router")) {
			sb_printf(&b, "  %-9s %-15s unseen, ", "router?", gs(e, "router_id"));
		} else {
			const struct json *va = json_get_arr(e, "virtual_addresses");
			sb_printf(&b, "  %-9s %-15s vrid %.0f, %zu member(s) ", "vrrp",
				  json_at(va, 0) ? json_at(va, 0)->s : "-", json_get_num(e, "vrid", 0),
				  json_len(json_get_arr(e, "members")));
		}
		ev_summary(&b, json_get_arr(e, "evidence"));
		row(f, sb_str(&b), c);
		sb_free(&b);
	}
	if (header)
		fputc('\n', f);
	const struct json *notes = json_get_arr(m, "notes");
	for (size_t i = 0; i < json_len(notes); i++)
		fprintf(f, "note: %s\n", json_at(notes, i)->s);
	(void)shown_hosts;
	return 0;
}

static void dot_id(struct sb *b, const char *s)
{
	sb_putc(b, '"');
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			sb_putc(b, '\\');
		sb_putc(b, *s);
	}
	sb_putc(b, '"');
}

char *nm_show_dot(const struct json *m, double minc)
{
	const struct json *ents = json_get_arr(m, "entities");
	const struct json *links = json_get_arr(m, "links");
	struct sb b;
	sb_init(&b);
	sb_puts(&b, "graph netmirror {\n  graph [rankdir=LR, fontname=\"Helvetica\"];\n"
		    "  node [fontname=\"Helvetica\", fontsize=10];\n  edge [fontsize=8];\n");
	for (size_t i = 0; i < json_len(ents); i++) {
		const struct json *e = json_at(ents, i);
		const char *t = gs(e, "type"), *id = gs(e, "id");
		double c = json_get_num(e, "confidence", 0);
		if (c < minc || !strcmp(t, "vlan"))
			continue;
		struct sb lab;
		sb_init(&lab);
		const char *shape = "ellipse", *style = "solid";
		if (!strcmp(t, "subnet")) {
			shape = "box";
			sb_printf(&lab, "%s", gs(e, "cidr"));
		} else if (!strcmp(t, "segment")) {
			shape = "box";
			style = "rounded";
			sb_printf(&lab, "%s", id + 8);
		} else if (!strcmp(t, "host")) {
			const char *nm = first_name(e), *ip = addr_in(e, NULL);
			sb_printf(&lab, "%s%s%s", nm ? nm : "", nm && ip ? "\\n" : "", ip ? ip : "");
			if (!lab.len)
				sb_puts(&lab, json_get_str(e, "mac") ? json_get_str(e, "mac") : id);
			const struct json *roles = json_get_arr(e, "roles");
			for (size_t r = 0; r < json_len(roles); r++)
				if (json_get_num(json_at(roles, r), "confidence", 0) >= minc)
					sb_printf(&lab, "\\n[%s]", gs(json_at(roles, r), "role"));
			if (!strcmp(gs(e, "location"), "remote"))
				style = "dashed";
		} else if (!strcmp(t, "switch")) {
			shape = "diamond";
			sb_printf(&lab, "%s", json_get_str(e, "name") ? json_get_str(e, "name") : "switch");
			if (!json_get_bool(e, "seen", 0))
				style = "dashed";
		} else if (!strcmp(t, "router")) {
			shape = "octagon";
			style = "dashed";
			sb_printf(&lab, "router %s", gs(e, "router_id"));
		} else if (!strcmp(t, "vrrp_group")) {
			shape = "hexagon";
			sb_printf(&lab, "VRRP %.0f", json_get_num(e, "vrid", 0));
		}
		sb_printf(&lab, "\\n%.2f", c);
		sb_puts(&b, "  ");
		dot_id(&b, id);
		sb_printf(&b, " [shape=%s, style=%s, label=", shape, style);
		dot_id(&b, sb_str(&lab));
		sb_puts(&b, "];\n");
		sb_free(&lab);
	}
	for (size_t i = 0; i < json_len(links); i++) {
		const struct json *l = json_at(links, i);
		double c = json_get_num(l, "confidence", 0);
		const char *k = gs(l, "kind");
		if (c < minc || !strcmp(k, "member_of") || !strcmp(k, "in_vlan"))
			continue;
		const struct json *fe = find_entity(ents, json_get_str(l, "from"));
		const struct json *te = find_entity(ents, json_get_str(l, "to"));
		if (!fe || !te || json_get_num(fe, "confidence", 0) < minc ||
		    json_get_num(te, "confidence", 0) < minc)
			continue;
		sb_puts(&b, "  ");
		dot_id(&b, gs(l, "from"));
		sb_puts(&b, " -- ");
		dot_id(&b, gs(l, "to"));
		sb_printf(&b, " [label=\"%s %.2f\"%s];\n", k, c, c < 0.5 ? ", style=dashed" : "");
	}
	sb_puts(&b, "}\n");
	return sb_take(&b);
}
