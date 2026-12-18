/* IPv4 header (RFC 791). Options are skipped. */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_ip4_parse(const uint8_t *p, size_t len, struct nm_ip4 *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	uint8_t vihl = rd_u8(&r);
	out->tos = rd_u8(&r);
	out->total_len = rd_u16(&r);
	out->id = rd_u16(&r);
	uint16_t frag = rd_u16(&r);
	out->ttl = rd_u8(&r);
	out->proto = rd_u8(&r);
	rd_u16(&r); /* checksum: not verified (offloading makes it unreliable) */
	out->src = rd_u32(&r);
	out->dst = rd_u32(&r);
	if (!rd_ok(&r) || (vihl >> 4) != 4)
		return -1;
	out->ihl = (uint8_t)((vihl & 0x0f) * 4);
	if (out->ihl < 20 || out->total_len < out->ihl)
		return -1;
	if (!rd_skip(&r, (size_t)out->ihl - 20))
		return -1;
	out->df = (frag >> 14) & 1;
	out->mf = (frag >> 13) & 1;
	out->frag_offset = frag & 0x1fff;
	out->payload_off = out->ihl;
	size_t want = (size_t)out->total_len - out->ihl;
	size_t have = rd_left(&r);
	if (want > have) {
		out->truncated = 1;
		want = have;
	}
	out->payload_len = want;
	return 0;
}
