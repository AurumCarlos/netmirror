/* LLDP (IEEE 802.1AB). */
#include "dissect.h"
#include "../rd.h"
#include "../util.h"

#include <stdio.h>
#include <string.h>

static void id_to_str(char *dst, size_t dsz, uint8_t subtype, const uint8_t *v, size_t n,
		      int is_chassis)
{
	/* chassis subtype 4 / port subtype 3 = MAC address */
	if (((is_chassis && subtype == 4) || (!is_chassis && subtype == 3)) && n == 6) {
		char m[18];
		fmt_mac(m, v);
		snprintf(dst, dsz, "%s", m);
		return;
	}
	int printable = n > 0;
	for (size_t i = 0; i < n; i++)
		if (v[i] < 0x20 || v[i] >= 0x7f)
			printable = 0;
	if (printable) {
		str_sanitize(dst, dsz, v, n);
		return;
	}
	size_t j = 0;
	dst[0] = 0;
	for (size_t i = 0; i < n && j + 3 < dsz; i++)
		j += (size_t)snprintf(dst + j, dsz - j, "%02x", v[i]);
}

int nm_lldp_parse(const uint8_t *p, size_t len, struct nm_lldp *out)
{
	struct rd r = rd_init(p, len);
	int seen = 0;
	memset(out, 0, sizeof(*out));
	while (rd_left(&r) >= 2) {
		uint16_t h = rd_u16(&r);
		uint8_t type = (uint8_t)(h >> 9);
		size_t tlen = h & 0x1ff;
		struct rd v = rd_sub(&r, tlen);
		if (!rd_ok(&r))
			return -1;
		if (type == 0)
			break;
		const uint8_t *rest;
		size_t n;
		switch (type) {
		case 1:
		case 2: {
			uint8_t st = rd_u8(&v);
			n = rd_left(&v);
			rest = rd_ptr(&v, n);
			if (!rest || n == 0)
				return -1;
			if (n > 64) {
				n = 64;
				out->truncated = 1;
			}
			if (type == 1) {
				out->chassis_subtype = st;
				memcpy(out->chassis, rest, n);
				out->chassis_len = n;
				id_to_str(out->chassis_str, sizeof(out->chassis_str), st, rest, n, 1);
			} else {
				out->port_subtype = st;
				memcpy(out->port, rest, n);
				out->port_len = n;
				id_to_str(out->port_str, sizeof(out->port_str), st, rest, n, 0);
			}
			seen |= type;
			break;
		}
		case 3:
			out->ttl = rd_u16(&v);
			if (!rd_ok(&v))
				return -1;
			seen |= 4;
			break;
		case 4:
		case 5:
		case 6:
			n = rd_left(&v);
			rest = rd_ptr(&v, n);
			if (type == 4)
				str_sanitize(out->port_desc, sizeof(out->port_desc), rest, n);
			else if (type == 5)
				str_sanitize(out->sysname, sizeof(out->sysname), rest, n);
			else
				str_sanitize(out->sysdesc, sizeof(out->sysdesc), rest, n);
			break;
		case 7:
			out->caps = rd_u16(&v);
			out->caps_enabled = rd_u16(&v);
			if (!rd_ok(&v))
				return -1;
			break;
		case 8: {
			uint8_t alen = rd_u8(&v);
			uint8_t sub = rd_u8(&v);
			if (rd_ok(&v) && sub == 1 && alen == 5) {
				out->mgmt4 = rd_u32(&v);
				out->has_mgmt4 = rd_ok(&v);
			}
			break;
		}
		case 127: {
			uint8_t oui[3];
			rd_bytes(&v, oui, 3);
			uint8_t sub = rd_u8(&v);
			if (rd_ok(&v) && oui[0] == 0x00 && oui[1] == 0x80 && oui[2] == 0xc2 && sub == 1) {
				out->pvid = rd_u16(&v);
				out->has_pvid = rd_ok(&v);
			}
			break;
		}
		default:
			break;
		}
	}
	/* chassis id and port id are mandatory */
	return (seen & 3) == 3 ? 0 : -1;
}
