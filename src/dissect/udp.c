/* UDP header (RFC 768). */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

int nm_udp_parse(const uint8_t *p, size_t len, struct nm_udp *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	out->sport = rd_u16(&r);
	out->dport = rd_u16(&r);
	out->length = rd_u16(&r);
	rd_u16(&r);
	if (!rd_ok(&r))
		return -1;
	/* length 0 is legal for jumbograms; otherwise it bounds the payload */
	if (out->length != 0 && out->length < 8)
		return -1;
	size_t want = out->length ? (size_t)out->length - 8 : rd_left(&r);
	if (want > rd_left(&r))
		want = rd_left(&r); /* truncated capture */
	out->payload_off = 8;
	out->payload_len = want;
	return 0;
}
