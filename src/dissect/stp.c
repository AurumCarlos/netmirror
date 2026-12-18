/* IEEE 802.1D STP / 802.1w RSTP / 802.1s MSTP (CIST part) BPDUs. */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

static void read_bid(struct rd *r, uint16_t *prio, uint8_t mac[6])
{
	*prio = rd_u16(r);
	rd_bytes(r, mac, 6);
}

int nm_stp_parse(const uint8_t *p, size_t len, struct nm_stp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->proto = rd_u16(&r);
	out->version = rd_u8(&r);
	out->type = rd_u8(&r);
	if (!rd_ok(&r) || out->proto != 0)
		return -1;
	if (out->type == 0x80)
		return 0; /* topology change notification: no body */
	if (out->type != 0x00 && out->type != 0x02)
		return -1;
	out->flags = rd_u8(&r);
	read_bid(&r, &out->root_prio, out->root_mac);
	out->root_cost = rd_u32(&r);
	read_bid(&r, &out->bridge_prio, out->bridge_mac);
	out->port_id = rd_u16(&r);
	out->msg_age = rd_u16(&r);
	out->max_age = rd_u16(&r);
	out->hello = rd_u16(&r);
	out->fwd_delay = rd_u16(&r);
	return rd_ok(&r) ? 0 : -1;
}
