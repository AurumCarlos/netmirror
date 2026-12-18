/* TCP header and options (RFC 9293). Payload is never interpreted. */
#include "dissect.h"
#include "../rd.h"

#include <stdio.h>
#include <string.h>

static void sig_add(char *sig, size_t sz, const char *tok)
{
	size_t l = strlen(sig);
	if (l + strlen(tok) + 2 >= sz)
		return;
	if (l)
		sig[l++] = ',';
	strcpy(sig + l, tok);
}

int nm_tcp_parse(const uint8_t *p, size_t len, struct nm_tcp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->sport = rd_u16(&r);
	out->dport = rd_u16(&r);
	out->seq = rd_u32(&r);
	out->ack = rd_u32(&r);
	uint8_t off = rd_u8(&r);
	out->flags = rd_u8(&r);
	out->window = rd_u16(&r);
	rd_u16(&r);
	rd_u16(&r);
	if (!rd_ok(&r))
		return -1;
	out->doff = (uint8_t)((off >> 4) * 4);
	if (out->doff < 20)
		return -1;
	struct rd o = rd_sub(&r, (size_t)out->doff - 20);
	if (!rd_ok(&o))
		return -1;
	while (rd_left(&o) > 0) {
		uint8_t kind = rd_u8(&o);
		if (kind == 0) {
			sig_add(out->optsig, sizeof(out->optsig), "E");
			break;
		}
		if (kind == 1) {
			sig_add(out->optsig, sizeof(out->optsig), "N");
			continue;
		}
		uint8_t olen = rd_u8(&o);
		if (!rd_ok(&o) || olen < 2)
			return -1;
		struct rd v = rd_sub(&o, (size_t)olen - 2);
		if (!rd_ok(&v))
			return -1;
		char tok[8];
		switch (kind) {
		case 2:
			out->mss = rd_u16(&v);
			out->has_mss = rd_ok(&v) && olen == 4;
			strcpy(tok, "M");
			break;
		case 3:
			out->wscale = rd_u8(&v);
			out->has_ws = rd_ok(&v) && olen == 3;
			strcpy(tok, "W");
			break;
		case 4:
			out->sack_ok = 1;
			strcpy(tok, "S");
			break;
		case 8:
			out->tsval = rd_u32(&v);
			out->has_ts = rd_ok(&v) && olen == 10;
			strcpy(tok, "T");
			break;
		default:
			snprintf(tok, sizeof(tok), "?%u", kind);
			break;
		}
		sig_add(out->optsig, sizeof(out->optsig), tok);
	}
	out->payload_off = out->doff;
	out->payload_len = rd_left(&r);
	return 0;
}
