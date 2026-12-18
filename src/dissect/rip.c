/* RIP version 1 and 2 (RFC 1058 / 2453). */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_rip_parse(const uint8_t *p, size_t len, struct nm_rip *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->cmd = rd_u8(&r);
	out->version = rd_u8(&r);
	rd_u16(&r);
	if (!rd_ok(&r) || (out->cmd != 1 && out->cmd != 2) || out->version < 1 ||
	    out->version > 2)
		return -1;
	if (rd_left(&r) % 20 != 0)
		return -1;
	while (rd_left(&r) >= 20) {
		struct nm_rip_rte e;
		e.afi = rd_u16(&r);
		e.tag = rd_u16(&r);
		e.addr = rd_u32(&r);
		e.mask = rd_u32(&r);
		e.nexthop = rd_u32(&r);
		e.metric = rd_u32(&r);
		if (e.afi == 0xffff) {
			out->auth = 1; /* authentication entry */
			continue;
		}
		if (out->nrte < NM_RIP_MAXRTE)
			out->rte[out->nrte++] = e;
		else
			out->truncated = 1;
	}
	return rd_ok(&r) ? 0 : -1;
}
