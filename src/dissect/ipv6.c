/* IPv6 header and extension-header chain (RFC 8200). */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

#define NH_HOPOPT 0
#define NH_ROUTING 43
#define NH_FRAGMENT 44
#define NH_AH 51
#define NH_DSTOPTS 60
#define NH_NONE 59

int nm_ip6_parse(const uint8_t *p, size_t len, struct nm_ip6 *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	uint32_t vtf = rd_u32(&r);
	out->plen = rd_u16(&r);
	uint8_t nh = rd_u8(&r);
	out->hlim = rd_u8(&r);
	rd_bytes(&r, out->src, 16);
	rd_bytes(&r, out->dst, 16);
	if (!rd_ok(&r) || (vtf >> 28) != 6)
		return -1;
	out->tclass = (uint8_t)(vtf >> 20);
	out->flow = vtf & 0xfffff;

	size_t want = out->plen;
	if (want > rd_left(&r)) {
		out->truncated = 1;
		want = rd_left(&r);
	}
	struct rd pl = rd_sub(&r, want);

	/* Walk at most 8 extension headers. */
	for (int i = 0; i < 8; i++) {
		if (nh == NH_HOPOPT || nh == NH_ROUTING || nh == NH_DSTOPTS) {
			uint8_t next = rd_u8(&pl);
			uint8_t hlen = rd_u8(&pl);
			if (!rd_skip(&pl, (size_t)hlen * 8 + 6))
				return -1;
			nh = next;
		} else if (nh == NH_FRAGMENT) {
			uint8_t next = rd_u8(&pl);
			rd_u8(&pl);
			uint16_t off = rd_u16(&pl);
			rd_u32(&pl);
			if (!rd_ok(&pl))
				return -1;
			if ((off >> 3) != 0)
				out->fragment = 1;
			nh = next;
		} else if (nh == NH_AH) {
			uint8_t next = rd_u8(&pl);
			uint8_t hlen = rd_u8(&pl);
			if (!rd_skip(&pl, ((size_t)hlen + 2) * 4 - 2))
				return -1;
			nh = next;
		} else {
			break;
		}
		if (out->fragment)
			break;
	}
	if (!rd_ok(&pl))
		return -1;
	out->proto = nh;
	out->payload_off = 40 + pl.off;
	out->payload_len = rd_left(&pl);
	return 0;
}
