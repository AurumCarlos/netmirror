/* Ethernet II and IEEE 802.3 (LLC / SNAP) framing, with VLAN tags. */
#include "dissect.h"
#include "../rd.h"

#include <string.h>

static int is_vlan_tpid(uint16_t t)
{
	return t == ETH_P_8021Q || t == ETH_P_8021AD || t == ETH_P_QINQ_OLD;
}

int nm_eth_parse(const uint8_t *p, size_t len, struct nm_eth *out)
{
	struct rd r = rd_init(p, len);
	memset(out, 0, sizeof(*out));
	rd_bytes(&r, out->dst, 6);
	rd_bytes(&r, out->src, 6);
	uint16_t type = rd_u16(&r);
	if (!rd_ok(&r))
		return -1;

	while (is_vlan_tpid(type)) {
		if (out->ntags >= NM_ETH_MAXTAGS)
			return -1; /* deeper stacks are not supported */
		const uint8_t *t = rd_ptr(&r, 4);
		if (!t)
			return -1;
		struct nm_dot1q *tag = &out->tag[out->ntags++];
		if (nm_dot1q_parse(t, 4, type, tag) != 0)
			return -1;
		type = tag->inner_type;
	}

	int llc_ethertype = type == 0x8870; /* "jumbo" LLC encapsulation */
	if (type >= 0x0600 && !llc_ethertype) {
		out->ethertype = type;
		out->payload_off = r.off;
		out->payload_len = rd_left(&r);
		return 0;
	}
	if (type > 1500 && !llc_ethertype)
		return -1; /* 1501..1535 is undefined */

	/* IEEE 802.3: type is the payload length. Trailing padding beyond the
	 * declared length is ignored; a capture shorter than the declared
	 * length is accepted (snaplen). */
	size_t plen = llc_ethertype ? rd_left(&r) : type;
	if (plen > rd_left(&r))
		plen = rd_left(&r);
	size_t llc_start = r.off;
	struct rd llc = rd_sub(&r, plen);
	out->llc = 1;
	out->dsap = rd_u8(&llc);
	out->ssap = rd_u8(&llc);
	out->ctrl = rd_u8(&llc);
	if (!rd_ok(&llc))
		return -1;
	if ((out->ctrl & 3) != 3) {
		/* I- or S-format LLC frames carry a 16-bit control field. */
		rd_u8(&llc);
		if (!rd_ok(&llc))
			return -1;
	}
	if (out->dsap == 0xaa && out->ssap == 0xaa) {
		uint8_t oui[3];
		rd_bytes(&llc, oui, 3);
		out->snap_pid = rd_u16(&llc);
		if (!rd_ok(&llc))
			return -1;
		out->snap = 1;
		out->snap_oui = (uint32_t)oui[0] << 16 | (uint32_t)oui[1] << 8 | oui[2];
		if (out->snap_oui == 0)
			out->ethertype = out->snap_pid; /* RFC 1042 encapsulation */
	}
	out->payload_off = llc_start + llc.off;
	out->payload_len = rd_left(&llc);
	return 0;
}
