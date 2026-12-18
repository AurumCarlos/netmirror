/* ARP over Ethernet for IPv4 (RFC 826). */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_arp_parse(const uint8_t *p, size_t len, struct nm_arp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	uint16_t htype = rd_u16(&r);
	uint16_t ptype = rd_u16(&r);
	uint8_t hlen = rd_u8(&r);
	uint8_t plen = rd_u8(&r);
	out->op = rd_u16(&r);
	if (!rd_ok(&r) || htype != 1 || ptype != 0x0800 || hlen != 6 || plen != 4)
		return -1;
	rd_bytes(&r, out->sha, 6);
	out->spa = rd_u32(&r);
	rd_bytes(&r, out->tha, 6);
	out->tpa = rd_u32(&r);
	if (!rd_ok(&r) || out->op == 0)
		return -1;
	return 0;
}
