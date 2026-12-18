/* Cisco Discovery Protocol v1/v2 (payload after the SNAP header). */
#include "dissect.h"
#include "../rd.h"
#include "../util.h"

#include <string.h>

static void tlv_str(struct rd *v, char *dst, size_t dsz)
{
	size_t n = rd_left(v);
	const uint8_t *s = rd_ptr(v, n);
	if (s)
		str_sanitize(dst, dsz, s, n);
}

int nm_cdp_parse(const uint8_t *p, size_t len, struct nm_cdp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->version = rd_u8(&r);
	out->ttl = rd_u8(&r);
	rd_u16(&r);
	if (!rd_ok(&r) || (out->version != 1 && out->version != 2))
		return -1;
	int ntlv = 0;
	while (rd_left(&r) >= 4) {
		uint16_t type = rd_u16(&r);
		uint16_t tlen = rd_u16(&r);
		if (!rd_ok(&r) || tlen < 4)
			return -1;
		struct rd v = rd_sub(&r, (size_t)tlen - 4);
		if (!rd_ok(&r))
			return -1;
		ntlv++;
		switch (type) {
		case 0x0001:
			tlv_str(&v, out->devid, sizeof(out->devid));
			break;
		case 0x0002: { /* addresses */
			uint32_t n = rd_u32(&v);
			for (uint32_t i = 0; i < n && rd_ok(&v); i++) {
				uint8_t ptype = rd_u8(&v);
				uint8_t plen = rd_u8(&v);
				const uint8_t *proto = rd_ptr(&v, plen);
				uint16_t alen = rd_u16(&v);
				struct rd a = rd_sub(&v, alen);
				if (!rd_ok(&v))
					return -1;
				if (ptype == 1 && plen == 1 && proto && proto[0] == 0xcc && alen == 4) {
					uint32_t ip = rd_u32(&a);
					if (out->naddr < 4)
						out->addr[out->naddr++] = ip;
					else
						out->truncated = 1;
				}
			}
			break;
		}
		case 0x0003:
			tlv_str(&v, out->portid, sizeof(out->portid));
			break;
		case 0x0004:
			out->caps = rd_u32(&v);
			break;
		case 0x0005:
			tlv_str(&v, out->swver, sizeof(out->swver));
			break;
		case 0x0006:
			tlv_str(&v, out->platform, sizeof(out->platform));
			break;
		case 0x0009:
			tlv_str(&v, out->vtp_domain, sizeof(out->vtp_domain));
			break;
		case 0x000a:
			out->native_vlan = rd_u16(&v);
			out->has_native_vlan = rd_ok(&v);
			break;
		default:
			break;
		}
	}
	return ntlv > 0 ? 0 : -1;
}
