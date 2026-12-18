/* mDNS (RFC 6762) and DNS-SD (RFC 6763) interpretation of a DNS message. */
#include "dissect.h"
#include "../util.h"

#include <stdio.h>
#include <string.h>

static void copy(char *dst, size_t dsz, const char *src, size_t n)
{
	if (n >= dsz)
		n = dsz - 1;
	memcpy(dst, src, n);
	dst[n] = 0;
}

/* "Inst Name._http._tcp.local" -> inst "Inst Name", type "_http._tcp",
 * domain "local". The instance part may itself contain dots. */
int nm_sd_split(const char *full, char *inst, size_t isz, char *type, size_t tsz,
		char *domain, size_t dsz)
{
	const char *proto = NULL;
	for (const char *s = full; (s = strstr(s, "._")) != NULL; s++) {
		if (strncmp(s, "._tcp.", 6) == 0 || strncmp(s, "._udp.", 6) == 0)
			proto = s;
	}
	if (!proto)
		return -1;
	/* service label is the "_xxx" label before the protocol */
	const char *svc = proto;
	while (svc > full && svc[-1] != '.')
		svc--;
	if (svc == proto || svc[0] != '_')
		return -1;
	const char *dom = proto + 6;
	if (!*dom)
		return -1;
	copy(type, tsz, svc, (size_t)(proto + 5 - svc));
	copy(domain, dsz, dom, strlen(dom));
	if (svc > full + 1)
		copy(inst, isz, full, (size_t)(svc - 1 - full));
	else
		copy(inst, isz, "", 0);
	return 0;
}

static struct nm_sd_service *find_svc(struct nm_mdns *m, const char *instance,
				      const char *type)
{
	for (int i = 0; i < m->nsvc; i++)
		if (!strcmp(m->svc[i].instance, instance) && !strcmp(m->svc[i].type, type))
			return &m->svc[i];
	if (m->nsvc >= NM_SD_MAX) {
		m->truncated = 1;
		return NULL;
	}
	struct nm_sd_service *s = &m->svc[m->nsvc++];
	memset(s, 0, sizeof(*s));
	snprintf(s->instance, sizeof(s->instance), "%s", instance);
	snprintf(s->type, sizeof(s->type), "%s", type);
	return s;
}

static int is_meta(const char *name)
{
	return strncmp(name, "_services._dns-sd._udp.", 23) == 0;
}

static int is_reverse(const char *name)
{
	size_t l = strlen(name);
	return (l > 13 && !strcmp(name + l - 13, ".in-addr.arpa")) ||
	       (l > 9 && !strcmp(name + l - 9, ".ip6.arpa"));
}

int nm_mdns_interpret(const struct nm_dns *dns, struct nm_mdns *out)
{
	memset(out, 0, sizeof(*out));
	out->response = dns->qr;
	out->truncated = dns->truncated;
	for (int i = 0; i < dns->nrr; i++) {
		const struct nm_dns_rr *rr = &dns->rr[i];
		char inst[NM_DNS_NAMELEN], type[64], dom[64];
		if (rr->section == DNS_SEC_QD) {
			if (out->nquery < NM_SD_MAX)
				snprintf(out->query[out->nquery++], NM_DNS_NAMELEN, "%s", rr->name);
			continue;
		}
		if (rr->section == DNS_SEC_NS && !dns->qr)
			continue; /* probe: proposed records, not yet owned */
		switch (rr->type) {
		case DNS_A:
		case DNS_AAAA:
			if (out->nhost >= NM_SD_MAX) {
				out->truncated = 1;
				break;
			}
			{
				struct nm_sd_host *h = &out->host[out->nhost++];
				memset(h, 0, sizeof(*h));
				snprintf(h->name, sizeof(h->name), "%s", rr->name);
				h->v6 = rr->type == DNS_AAAA;
				if (h->v6)
					memcpy(h->ip6, rr->d.aaaa, 16);
				else
					h->ip4 = rr->d.a;
			}
			break;
		case DNS_PTR:
			if (is_meta(rr->name) || is_reverse(rr->name))
				break;
			if (nm_sd_split(rr->d.target, inst, sizeof(inst), type, sizeof(type),
					dom, sizeof(dom)) == 0 && inst[0])
				find_svc(out, inst, type);
			break;
		case DNS_SRV:
			if (nm_sd_split(rr->name, inst, sizeof(inst), type, sizeof(type), dom,
					sizeof(dom)) == 0 && inst[0]) {
				struct nm_sd_service *s = find_svc(out, inst, type);
				if (s) {
					s->port = rr->d.srv.port;
					snprintf(s->target, sizeof(s->target), "%s", rr->d.srv.target);
					snprintf(s->domain, sizeof(s->domain), "%s", dom);
				}
			}
			break;
		case DNS_TXT:
			if (nm_sd_split(rr->name, inst, sizeof(inst), type, sizeof(type), dom,
					sizeof(dom)) == 0 && inst[0]) {
				struct nm_sd_service *s = find_svc(out, inst, type);
				if (s)
					snprintf(s->txt, sizeof(s->txt), "%s", rr->d.txt);
			}
			break;
		default:
			break;
		}
	}
	return 0;
}

int nm_mdns_parse(const uint8_t *p, size_t len, struct nm_mdns *out)
{
	static _Thread_local struct nm_dns dns;
	if (nm_dns_parse(p, len, &dns) != 0)
		return -1;
	return nm_mdns_interpret(&dns, out);
}
