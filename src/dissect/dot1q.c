/* IEEE 802.1Q / 802.1ad VLAN tag. p points just after the TPID. */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_dot1q_parse(const uint8_t *p, size_t len, uint16_t tpid, struct nm_dot1q *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	uint16_t tci = rd_u16(&r);
	uint16_t inner = rd_u16(&r);
	if (!rd_ok(&r))
		return -1;
	out->tpid = tpid;
	out->pcp = (uint8_t)(tci >> 13);
	out->dei = (uint8_t)((tci >> 12) & 1);
	out->vid = tci & 0x0fff;
	out->inner_type = inner;
	return 0;
}
