/* LLMNR (RFC 4795): DNS wire format on UDP 5355. */
#include "dissect.h"

#include <stdio.h>
#include <string.h>

int nm_llmnr_parse(const uint8_t *p, size_t len, struct nm_llmnr *out)
{
	static _Thread_local struct nm_dns dns;
	memset(out, 0, sizeof(*out));
	if (nm_dns_parse(p, len, &dns) != 0)
		return -1;
	if (dns.opcode != 0 || dns.qdcount != 1)
		return -1; /* RFC 4795: exactly one question */
	out->response = dns.qr;
	out->truncated = dns.truncated;
	for (int i = 0; i < dns.nrr; i++) {
		const struct nm_dns_rr *rr = &dns.rr[i];
		if (rr->section == DNS_SEC_QD) {
			snprintf(out->qname, sizeof(out->qname), "%s", rr->name);
			continue;
		}
		if (rr->section != DNS_SEC_AN || (rr->type != DNS_A && rr->type != DNS_AAAA))
			continue;
		if (out->nans >= (int)(sizeof(out->ans) / sizeof(out->ans[0]))) {
			out->truncated = 1;
			continue;
		}
		struct nm_sd_host *h = &out->ans[out->nans++];
		snprintf(h->name, sizeof(h->name), "%s", rr->name);
		h->v6 = rr->type == DNS_AAAA;
		if (h->v6)
			memcpy(h->ip6, rr->d.aaaa, 16);
		else
			h->ip4 = rr->d.a;
	}
	return 0;
}
