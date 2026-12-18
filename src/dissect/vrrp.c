/* VRRP version 2 (RFC 3768) and 3 (RFC 5798). */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_vrrp_parse(const uint8_t *p, size_t len, int is_ipv6, struct nm_vrrp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	uint8_t vt = rd_u8(&r);
	out->vrid = rd_u8(&r);
	out->prio = rd_u8(&r);
	out->count = rd_u8(&r);
	if (!rd_ok(&r))
		return -1;
	out->version = vt >> 4;
	out->type = vt & 0xf;
	if (out->type != 1 || out->vrid == 0)
		return -1;
	if (out->version == 2) {
		if (is_ipv6)
			return -1;
		rd_u8(&r); /* auth type */
		out->adv_int = rd_u8(&r);
		rd_u16(&r);
	} else if (out->version == 3) {
		out->adv_int = rd_u16(&r) & 0x0fff;
		rd_u16(&r);
	} else {
		return -1;
	}
	out->v6 = is_ipv6;
	for (int i = 0; i < out->count; i++) {
		uint32_t a = 0;
		uint8_t a6[16];
		if (is_ipv6)
			rd_bytes(&r, a6, 16);
		else
			a = rd_u32(&r);
		if (!rd_ok(&r))
			return -1;
		if (out->nip >= NM_VRRP_MAXIP) {
			out->truncated = 1;
			continue;
		}
		if (is_ipv6)
			memcpy(out->ip6[out->nip], a6, 16);
		else
			out->ip4[out->nip] = a;
		out->nip++;
	}
	return 0;
}
