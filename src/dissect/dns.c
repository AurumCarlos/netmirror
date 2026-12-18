/* DNS message parser (RFC 1035) shared by DNS, mDNS and LLMNR. */
#include "dissect.h"
#include "../rd.h"
#include "../util.h"

#include <stdio.h>
#include <string.h>

int nm_dns_name(const uint8_t *msg, size_t len, size_t *offp, char *out, size_t outsz)
{
	size_t off = *offp;
	size_t end = 0;     /* where parsing continues after the name */
	size_t limit = off; /* pointers must go strictly backwards */
	size_t j = 0;
	int jumped = 0, hops = 0;

	if (outsz == 0)
		return -1;
	out[0] = 0;
	for (;;) {
		if (off >= len)
			return -1;
		uint8_t l = msg[off];
		if ((l & 0xc0) == 0xc0) {
			if (off + 1 >= len)
				return -1;
			size_t ptr = ((size_t)(l & 0x3f) << 8) | msg[off + 1];
			if (!jumped)
				end = off + 2;
			if (ptr >= limit || ++hops > 64)
				return -1;
			limit = ptr;
			off = ptr;
			jumped = 1;
			continue;
		}
		if ((l & 0xc0) != 0)
			return -1; /* extended label types are not supported */
		off++;
		if (l == 0)
			break;
		if (off + l > len)
			return -1;
		if (j + (j ? 1 : 0) + l >= outsz || j + l + 1 > 255)
			return -1;
		if (j)
			out[j++] = '.';
		for (size_t k = 0; k < l; k++) {
			uint8_t c = msg[off + k];
			out[j++] = (c < 0x20 || c == 0x7f) ? '?' : (char)c;
		}
		out[j] = 0;
		off += l;
	}
	*offp = jumped ? end : off;
	return 0;
}

static int parse_rr(const uint8_t *p, size_t len, struct rd *r, int section,
		    struct nm_dns_rr *rr)
{
	size_t off = r->off;
	memset(rr, 0, sizeof(*rr));
	if (nm_dns_name(p, len, &off, rr->name, sizeof(rr->name)) != 0)
		return -1;
	r->off = off;
	rr->section = (uint8_t)section;
	rr->type = rd_u16(r);
	uint16_t cls = rd_u16(r);
	rr->cls = cls & 0x7fff;
	rr->cls_top = cls >> 15;
	if (section == DNS_SEC_QD)
		return rd_ok(r) ? 0 : -1;
	rr->ttl = rd_u32(r);
	rr->rdlen = rd_u16(r);
	size_t rdstart = r->off;
	struct rd d = rd_sub(r, rr->rdlen);
	if (!rd_ok(r))
		return -1;
	size_t noff;
	switch (rr->type) {
	case DNS_A:
		if (rr->rdlen != 4)
			return -1;
		rr->d.a = rd_u32(&d);
		break;
	case DNS_AAAA:
		if (rr->rdlen != 16)
			return -1;
		rd_bytes(&d, rr->d.aaaa, 16);
		break;
	case DNS_PTR:
	case DNS_CNAME:
	case DNS_NS:
		noff = rdstart;
		if (nm_dns_name(p, rdstart + rr->rdlen, &noff, rr->d.target,
				sizeof(rr->d.target)) != 0)
			return -1;
		break;
	case DNS_SRV:
		rr->d.srv.prio = rd_u16(&d);
		rr->d.srv.weight = rd_u16(&d);
		rr->d.srv.port = rd_u16(&d);
		if (!rd_ok(&d))
			return -1;
		noff = rdstart + 6;
		if (nm_dns_name(p, rdstart + rr->rdlen, &noff, rr->d.srv.target,
				sizeof(rr->d.srv.target)) != 0)
			return -1;
		break;
	case DNS_TXT:
	case DNS_HINFO: {
		size_t j = 0;
		while (rd_left(&d) > 0) {
			uint8_t sl = rd_u8(&d);
			const uint8_t *s = rd_ptr(&d, sl);
			if (!s)
				return -1;
			char tmp[NM_DNS_NAMELEN];
			str_sanitize(tmp, sizeof(tmp), s, sl);
			size_t tl = strlen(tmp);
			if (j + tl + 2 < sizeof(rr->d.txt)) {
				if (j)
					rr->d.txt[j++] = ';';
				memcpy(rr->d.txt + j, tmp, tl);
				j += tl;
				rr->d.txt[j] = 0;
			}
		}
		break;
	}
	default:
		break;
	}
	return 0;
}

int nm_dns_parse(const uint8_t *p, size_t len, struct nm_dns *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->id = rd_u16(&r);
	out->flags = rd_u16(&r);
	out->qdcount = rd_u16(&r);
	out->ancount = rd_u16(&r);
	out->nscount = rd_u16(&r);
	out->arcount = rd_u16(&r);
	if (!rd_ok(&r))
		return -1;
	out->qr = out->flags >> 15;
	out->opcode = (out->flags >> 11) & 0xf;
	out->aa = (out->flags >> 10) & 1;
	out->tc = (out->flags >> 9) & 1;
	out->rcode = out->flags & 0xf;

	const uint16_t counts[4] = { out->qdcount, out->ancount, out->nscount, out->arcount };
	/* Each record takes at least 5 bytes (question) or 11 (RR): reject
	 * counts that cannot fit before iterating. */
	if ((size_t)counts[0] * 5 + ((size_t)counts[1] + counts[2] + counts[3]) * 11 > len - 12)
		return -1;
	for (int s = 0; s < 4; s++) {
		for (unsigned i = 0; i < counts[s]; i++) {
			struct nm_dns_rr tmp;
			struct nm_dns_rr *rr = out->nrr < NM_DNS_MAXRR ? &out->rr[out->nrr] : &tmp;
			if (parse_rr(p, len, &r, s, rr) != 0)
				return -1;
			if (out->nrr < NM_DNS_MAXRR)
				out->nrr++;
			else
				out->truncated = 1;
		}
	}
	return 0;
}
