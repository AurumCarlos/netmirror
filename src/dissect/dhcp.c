/* DHCPv4 (RFC 2131 / 2132). Option overload (52) is not followed. */
#include "dissect.h"
#include "../rd.h"
#include "../util.h"

#include <string.h>

static void get_addrs(struct rd *o, uint32_t *dst, int *n, int max, int *trunc)
{
	while (rd_left(o) >= 4) {
		uint32_t a = rd_u32(o);
		if (*n < max)
			dst[(*n)++] = a;
		else
			*trunc = 1;
	}
}

static void get_str(struct rd *o, char *dst, size_t dsz)
{
	size_t n = rd_left(o);
	const uint8_t *s = rd_ptr(o, n);
	if (s)
		str_sanitize(dst, dsz, s, n);
}

int nm_dhcp_parse(const uint8_t *p, size_t len, struct nm_dhcp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->op = rd_u8(&r);
	out->htype = rd_u8(&r);
	out->hlen = rd_u8(&r);
	out->hops = rd_u8(&r);
	out->xid = rd_u32(&r);
	out->secs = rd_u16(&r);
	out->flags = rd_u16(&r);
	out->ciaddr = rd_u32(&r);
	out->yiaddr = rd_u32(&r);
	out->siaddr = rd_u32(&r);
	out->giaddr = rd_u32(&r);
	rd_bytes(&r, out->chaddr, 16);
	rd_skip(&r, 64 + 128); /* sname, file */
	uint32_t cookie = rd_u32(&r);
	if (!rd_ok(&r))
		return -1;
	if ((out->op != 1 && out->op != 2) || cookie != 0x63825363 || out->hlen > 16)
		return -1;

	while (rd_left(&r) > 0) {
		uint8_t code = rd_u8(&r);
		if (code == 0)
			continue;
		if (code == 255)
			break;
		uint8_t olen = rd_u8(&r);
		struct rd o = rd_sub(&r, olen);
		if (!rd_ok(&o))
			return -1;
		switch (code) {
		case 1:
			out->mask = rd_u32(&o);
			out->has_mask = rd_ok(&o) && olen == 4;
			break;
		case 3:
			get_addrs(&o, out->routers, &out->nrouters, NM_DHCP_MAXADDR, &out->truncated);
			break;
		case 6:
			get_addrs(&o, out->dns, &out->ndns, NM_DHCP_MAXADDR, &out->truncated);
			break;
		case 12:
			get_str(&o, out->hostname, sizeof(out->hostname));
			break;
		case 15:
			get_str(&o, out->domain, sizeof(out->domain));
			break;
		case 50:
			out->req_ip = rd_u32(&o);
			out->has_req_ip = rd_ok(&o);
			break;
		case 51:
			out->lease = rd_u32(&o);
			out->has_lease = rd_ok(&o);
			break;
		case 53:
			out->msgtype = rd_u8(&o);
			if (!rd_ok(&o))
				out->msgtype = 0;
			break;
		case 54:
			out->server_id = rd_u32(&o);
			out->has_server_id = rd_ok(&o);
			break;
		case 55: {
			size_t n = rd_left(&o);
			if (n > sizeof(out->prl)) {
				n = sizeof(out->prl);
				out->truncated = 1;
			}
			rd_bytes(&o, out->prl, n);
			out->nprl = (int)n;
			break;
		}
		case 57:
			out->max_size = rd_u16(&o);
			break;
		case 60:
			get_str(&o, out->vendor, sizeof(out->vendor));
			break;
		case 61: {
			size_t n = rd_left(&o);
			if (n > sizeof(out->client_id))
				n = sizeof(out->client_id);
			rd_bytes(&o, out->client_id, n);
			out->client_id_len = (int)n;
			break;
		}
		case 81:
			/* flags, rcode1, rcode2, then name (ASCII or wire format) */
			if (rd_skip(&o, 3)) {
				size_t n = rd_left(&o);
				const uint8_t *s = rd_ptr(&o, n);
				if (s && n && s[0] < 64 && n > 1) {
					/* canonical wire encoding: convert labels */
					char tmp[128];
					size_t j = 0, i = 0;
					while (i < n && s[i] && j + 1 < sizeof(tmp)) {
						size_t l = s[i++];
						if (j)
							tmp[j++] = '.';
						for (size_t k = 0; k < l && i < n && j + 1 < sizeof(tmp); k++)
							tmp[j++] = (char)s[i++];
					}
					str_sanitize(out->fqdn, sizeof(out->fqdn), (const uint8_t *)tmp, j);
				} else if (s) {
					str_sanitize(out->fqdn, sizeof(out->fqdn), s, n);
				}
			}
			break;
		default:
			break;
		}
	}
	return rd_ok(&r) ? 0 : -1;
}
