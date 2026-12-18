/* ICMPv6 with Neighbor Discovery (RFC 4861) and RDNSS (RFC 8106). */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

static int parse_options(struct rd *r, struct nm_icmp6 *out)
{
	while (rd_left(r) > 0) {
		uint8_t type = rd_u8(r);
		uint8_t olen = rd_u8(r);
		if (!rd_ok(r) || olen == 0)
			return -1; /* zero length is invalid (and would loop) */
		struct rd o = rd_sub(r, (size_t)olen * 8 - 2);
		if (!rd_ok(&o))
			return -1;
		switch (type) {
		case 1:
			if (rd_bytes(&o, out->slla, 6))
				out->has_slla = 1;
			break;
		case 2:
			if (rd_bytes(&o, out->tlla, 6))
				out->has_tlla = 1;
			break;
		case 3: {
			struct nm_ndp_prefix pf;
			memset(&pf, 0, sizeof(pf));
			pf.plen = rd_u8(&o);
			pf.flags = rd_u8(&o);
			pf.valid = rd_u32(&o);
			pf.preferred = rd_u32(&o);
			rd_u32(&o);
			rd_bytes(&o, pf.prefix, 16);
			if (!rd_ok(&o) || pf.plen > 128)
				return -1;
			if (out->nprefix < NM_NDP_MAXPFX)
				out->prefix[out->nprefix++] = pf;
			else
				out->truncated = 1;
			break;
		}
		case 5:
			rd_u16(&o);
			out->mtu = rd_u32(&o);
			if (!rd_ok(&o))
				return -1;
			break;
		case 25:
			rd_u16(&o);
			out->rdnss_lifetime = rd_u32(&o);
			while (rd_left(&o) >= 16) {
				uint8_t a[16];
				rd_bytes(&o, a, 16);
				if (out->nrdnss < NM_NDP_MAXRDNSS)
					memcpy(out->rdnss[out->nrdnss++], a, 16);
				else
					out->truncated = 1;
			}
			if (!rd_ok(&o))
				return -1;
			break;
		default:
			break;
		}
	}
	return rd_ok(r) ? 0 : -1;
}

int nm_icmp6_parse(const uint8_t *p, size_t len, struct nm_icmp6 *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->type = rd_u8(&r);
	out->code = rd_u8(&r);
	rd_u16(&r); /* checksum */
	if (!rd_ok(&r))
		return -1;
	switch (out->type) {
	case ICMP6_RS:
		rd_u32(&r);
		break;
	case ICMP6_RA:
		out->cur_hlim = rd_u8(&r);
		out->ra_flags = rd_u8(&r);
		out->router_lifetime = rd_u16(&r);
		out->reachable = rd_u32(&r);
		out->retrans = rd_u32(&r);
		break;
	case ICMP6_NS:
		rd_u32(&r);
		rd_bytes(&r, out->target, 16);
		break;
	case ICMP6_NA:
		out->na_flags = rd_u32(&r);
		rd_bytes(&r, out->target, 16);
		break;
	default:
		return 0; /* other ICMPv6 types: header only */
	}
	if (!rd_ok(&r))
		return -1;
	return parse_options(&r, out);
}
