/*
 * mkpcap - writes the unit-test frames (tests/unit/vectors.h) to a pcapng
 * file, as three rounds 30 s apart, for the offline integration test. The
 * frames are synthetic: no capture of a real network is stored in the
 * repository.
 *
 *   mkpcap OUT.pcapng
 */
#include <ctype.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "pcapng_w.h"
#include "util.h"
#include "../unit/vectors.h"

static size_t unhex(uint8_t *buf, size_t cap, const char *s)
{
	size_t n = 0;
	int hi = -1;
	for (; *s; s++) {
		if (!isxdigit((unsigned char)*s))
			continue;
		int v = isdigit((unsigned char)*s) ? *s - '0' : tolower((unsigned char)*s) - 'a' + 10;
		if (hi < 0) {
			hi = v;
		} else {
			if (n >= cap)
				nm_die("frame too long");
			buf[n++] = (uint8_t)(hi << 4 | v);
			hi = -1;
		}
	}
	return n;
}

int main(int argc, char **argv)
{
	static const char *const frames[] = {
		H_ARP, H_VLAN_ARP, H_QINQ, H_STP, H_RSTP, H_CDP, H_LLDP, H_DHCP_ACK, H_DHCP_REQ,
		H_DNS_RESP, H_DNS_PTR, H_MDNS, H_LLMNR, H_NBNS_REG, H_NBSTAT, H_SSDP, H_RA, H_NS_HBH,
		H_TCP_SYN, H_OSPF, H_RIP, H_VRRP2, H_VRRP3,
	};
	if (argc != 2) {
		fprintf(stderr, "usage: mkpcap OUT.pcapng\n");
		return 2;
	}
	int fd = open(argv[1], O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		nm_die("cannot create %s", argv[1]);
	struct pcapng_w w;
	if (pcapng_w_open_fd(&w, fd, 1, 262144, "synthetic0", "synthetic frames from netmirror's unit tests") != 0)
		return 1;
	uint8_t buf[2048];
	uint64_t t0 = 1700000000ull * 1000000000ull;
	for (int round = 0; round < 3; round++)
		for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
			size_t n = unhex(buf, sizeof(buf), frames[i]);
			uint64_t ts = t0 + (uint64_t)round * 30000000000ull + (uint64_t)i * 100000000ull;
			if (pcapng_w_packet(&w, ts, buf, (uint32_t)n, (uint32_t)n) != 0)
				return 1;
		}
	return pcapng_w_close(&w) == 0 ? 0 : 1;
}
