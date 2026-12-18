/* NetBIOS name service (RFC 1001 / 1002) on UDP 137. */
#include "dissect.h"
#include "../rd.h"
#include "../util.h"

#include <string.h>

int nm_nb_decode(const uint8_t enc[32], struct nm_nb_name *out)
{
	uint8_t raw[16];
	memset(out, 0, sizeof(*out));
	for (int i = 0; i < 16; i++) {
		uint8_t hi = enc[2 * i], lo = enc[2 * i + 1];
		if (hi < 'A' || hi > 'P' || lo < 'A' || lo > 'P')
			return -1;
		raw[i] = (uint8_t)(((hi - 'A') << 4) | (lo - 'A'));
	}
	size_t n = 15;
	while (n > 0 && (raw[n - 1] == ' ' || raw[n - 1] == 0))
		n--;
	str_sanitize(out->name, sizeof(out->name), raw, n);
	out->suffix = raw[15];
	return 0;
}

/* Reads a NetBIOS name: length byte 32, 32 encoded bytes, then scope labels
 * (skipped) or a compression pointer. */
static int read_nbname(struct rd *r, struct nm_nb_name *out)
{
	uint8_t l = rd_u8(r);
	if (!rd_ok(r))
		return -1;
	if ((l & 0xc0) == 0xc0) {
		/* pointer to the question name (used in responses) */
		rd_u8(r);
		memset(out, 0, sizeof(*out));
		return rd_ok(r) ? 1 : -1;
	}
	if (l != 32)
		return -1;
	const uint8_t *enc = rd_ptr(r, 32);
	if (!enc || nm_nb_decode(enc, out) != 0)
		return -1;
	/* scope id labels */
	for (int i = 0; i < 64; i++) {
		uint8_t sl = rd_u8(r);
		if (!rd_ok(r))
			return -1;
		if (sl == 0)
			return 0;
		if ((sl & 0xc0) == 0xc0) {
			rd_u8(r);
			return rd_ok(r) ? 0 : -1;
		}
		if (!rd_skip(r, sl))
			return -1;
	}
	return -1;
}

int nm_nbns_parse(const uint8_t *p, size_t len, struct nm_nbns *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->id = rd_u16(&r);
	uint16_t flags = rd_u16(&r);
	uint16_t qd = rd_u16(&r), an = rd_u16(&r), ns = rd_u16(&r), ar = rd_u16(&r);
	if (!rd_ok(&r))
		return -1;
	out->response = flags >> 15;
	out->opcode = (flags >> 11) & 0xf;
	out->rcode = flags & 0xf;
	if (qd > 1 || an > 1 || ns > 1 || ar > 1)
		return -1; /* NBNS packets carry at most one of each */

	if (qd) {
		if (read_nbname(&r, &out->q) != 0)
			return -1;
		rd_u16(&r);
		rd_u16(&r);
		if (!rd_ok(&r))
			return -1;
		out->has_q = 1;
	}
	int nrr = an + ns + ar;
	for (int i = 0; i < nrr; i++) {
		struct nm_nb_name nm;
		int pr = read_nbname(&r, &nm);
		if (pr < 0)
			return -1;
		if (pr == 1)
			nm = out->q;
		uint16_t type = rd_u16(&r);
		rd_u16(&r); /* class */
		rd_u32(&r); /* ttl */
		uint16_t rdlen = rd_u16(&r);
		struct rd d = rd_sub(&r, rdlen);
		if (!rd_ok(&r))
			return -1;
		if (i == 0) {
			out->has_rr = 1;
			out->rr = nm;
			out->rr_type = type;
		}
		if (type == 0x20) { /* NB: (flags, address)* */
			while (rd_left(&d) >= 6) {
				uint16_t f = rd_u16(&d);
				uint32_t a = rd_u32(&d);
				if (out->naddr < 4) {
					out->addr_flags[out->naddr] = f;
					out->addr[out->naddr++] = a;
				} else {
					out->truncated = 1;
				}
			}
		} else if (type == 0x21) { /* NBSTAT */
			uint8_t n = rd_u8(&d);
			for (int k = 0; k < n; k++) {
				uint8_t raw[16];
				if (!rd_bytes(&d, raw, 16))
					return -1;
				uint16_t f = rd_u16(&d);
				if (!rd_ok(&d))
					return -1;
				if (out->nnames >= NM_NBNS_MAXNAMES) {
					out->truncated = 1;
					continue;
				}
				struct nm_nb_name *e = &out->names[out->nnames++];
				size_t l = 15;
				while (l > 0 && (raw[l - 1] == ' ' || raw[l - 1] == 0))
					l--;
				str_sanitize(e->name, sizeof(e->name), raw, l);
				e->suffix = raw[15];
				e->flags = f;
			}
			rd_bytes(&d, out->unit_id, 6);
		}
	}
	return 0;
}
