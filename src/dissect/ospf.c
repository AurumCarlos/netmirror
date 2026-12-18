/* OSPFv2 (RFC 2328): common header, hello body. */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_ospf_parse(const uint8_t *p, size_t len, struct nm_ospf *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->version = rd_u8(&r);
	out->type = rd_u8(&r);
	out->pkt_len = rd_u16(&r);
	out->router_id = rd_u32(&r);
	out->area_id = rd_u32(&r);
	rd_u16(&r); /* checksum */
	out->auth_type = rd_u16(&r);
	rd_skip(&r, 8); /* authentication */
	if (!rd_ok(&r) || out->version != 2 || out->type < 1 || out->type > 5 ||
	    out->pkt_len < 24)
		return -1;
	if (out->type != 1)
		return 0;
	size_t body = (size_t)out->pkt_len - 24;
	if (body > rd_left(&r)) {
		body = rd_left(&r);
		out->truncated = 1;
	}
	struct rd h = rd_sub(&r, body);
	out->mask = rd_u32(&h);
	out->hello_int = rd_u16(&h);
	out->options = rd_u8(&h);
	out->prio = rd_u8(&h);
	out->dead_int = rd_u32(&h);
	out->dr = rd_u32(&h);
	out->bdr = rd_u32(&h);
	if (!rd_ok(&h))
		return -1;
	while (rd_left(&h) >= 4) {
		uint32_t n = rd_u32(&h);
		if (out->nnbr < NM_OSPF_MAXNBR)
			out->nbr[out->nnbr++] = n;
		else
			out->truncated = 1;
	}
	return 0;
}
