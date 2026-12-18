/*
 * vlanbr - userspace 802.1Q tagging relay for the netns test bench.
 *
 * The bench kernel may lack the 8021q module and bridge VLAN filtering, so
 * this tool plays the part of a switch's trunk port: frames received on an
 * access interface are sent on the trunk with that interface's VLAN tag, and
 * tagged frames received on the trunk are sent untagged to the matching
 * access interface.
 *
 *   vlanbr TRUNK_IF ACCESS_IF:VID [ACCESS_IF:VID ...]
 *
 * A test tool: it forwards packets on purpose and is not part of netmirror.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "util.h"

#define MAXP 16

static volatile sig_atomic_t stop;
static void on_sig(int s)
{
	(void)s;
	stop = 1;
}

struct port {
	char name[IF_NAMESIZE];
	int ifindex;
	int fd;
	uint16_t vid; /* 0 for the trunk */
};

static void port_open(struct port *p)
{
	p->ifindex = (int)if_nametoindex(p->name);
	if (!p->ifindex)
		nm_die("%s: %s", p->name, strerror(errno));
	p->fd = socket(AF_PACKET, SOCK_RAW, htons(0x0003 /* ETH_P_ALL */));
	if (p->fd < 0)
		nm_die("socket: %s", strerror(errno));
	int one = 1;
	if (setsockopt(p->fd, SOL_PACKET, PACKET_AUXDATA, &one, sizeof(one)) < 0)
		nm_die("PACKET_AUXDATA: %s", strerror(errno));
	struct sockaddr_ll sa;
	memset(&sa, 0, sizeof(sa));
	sa.sll_family = AF_PACKET;
	sa.sll_protocol = htons(0x0003);
	sa.sll_ifindex = p->ifindex;
	if (bind(p->fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		nm_die("bind %s: %s", p->name, strerror(errno));
}

static void port_send(const struct port *p, const uint8_t *f, size_t n)
{
	if (send(p->fd, f, n, 0) < 0 && errno != ENOBUFS)
		nm_warn("send %s: %s", p->name, strerror(errno));
}

int main(int argc, char **argv)
{
	struct port ports[MAXP];
	int np = 0;
	if (argc < 3 || argc - 1 > MAXP) {
		fprintf(stderr, "usage: vlanbr TRUNK_IF ACCESS_IF:VID [ACCESS_IF:VID ...]\n");
		return 2;
	}
	for (int i = 1; i < argc; i++) {
		struct port *p = &ports[np++];
		memset(p, 0, sizeof(*p));
		char *c = strchr(argv[i], ':');
		size_t l = c ? (size_t)(c - argv[i]) : strlen(argv[i]);
		if (l == 0 || l >= sizeof(p->name))
			nm_die("bad interface: %s", argv[i]);
		memcpy(p->name, argv[i], l);
		if (i > 1) {
			long v = c ? strtol(c + 1, NULL, 10) : 0;
			if (v < 1 || v > 4094)
				nm_die("bad VLAN in %s", argv[i]);
			p->vid = (uint16_t)v;
		}
		port_open(p);
	}
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sig;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	struct pollfd pf[MAXP];
	for (int i = 0; i < np; i++) {
		pf[i].fd = ports[i].fd;
		pf[i].events = POLLIN;
	}
	uint8_t buf[2048 + 4];
	union {
		struct cmsghdr h;
		char b[CMSG_SPACE(sizeof(struct tpacket_auxdata))];
	} ctl;
	while (!stop) {
		int r = poll(pf, (nfds_t)np, 500);
		if (r < 0) {
			if (errno == EINTR)
				continue;
			nm_die("poll: %s", strerror(errno));
		}
		for (int i = 0; i < np; i++) {
			if (!(pf[i].revents & POLLIN))
				continue;
			struct sockaddr_ll from;
			struct iovec iov = { buf + 4, sizeof(buf) - 4 };
			struct msghdr mh = { .msg_name = &from, .msg_namelen = sizeof(from),
					     .msg_iov = &iov, .msg_iovlen = 1,
					     .msg_control = &ctl, .msg_controllen = sizeof(ctl) };
			ssize_t n = recvmsg(ports[i].fd, &mh, MSG_DONTWAIT);
			if (n < 14)
				continue;
			if (from.sll_pkttype == PACKET_OUTGOING)
				continue;
			uint8_t *f = buf + 4;
			size_t len = (size_t)n;
			int has_tag = 0;
			uint16_t tci = 0;
			for (struct cmsghdr *c = CMSG_FIRSTHDR(&mh); c; c = CMSG_NXTHDR(&mh, c)) {
				if (c->cmsg_level == SOL_PACKET && c->cmsg_type == PACKET_AUXDATA) {
					struct tpacket_auxdata ad;
					memcpy(&ad, CMSG_DATA(c), sizeof(ad));
					if (ad.tp_status & TP_STATUS_VLAN_VALID) {
						has_tag = 1;
						tci = ad.tp_vlan_tci;
					}
				}
			}
			if (ports[i].vid == 0) {
				/* trunk -> access: untag */
				if (!has_tag && len >= 18 && f[12] == 0x81 && f[13] == 0x00) {
					tci = (uint16_t)(f[14] << 8 | f[15]);
					memmove(f + 12, f + 16, len - 16);
					len -= 4;
					has_tag = 1;
				}
				if (!has_tag)
					continue;
				for (int k = 1; k < np; k++)
					if (ports[k].vid == (tci & 0x0fff))
						port_send(&ports[k], f, len);
			} else {
				/* access -> trunk: tag */
				if (len > 1514 + 4)
					continue;
				uint8_t *t = buf;
				memmove(t, f, 12);
				t[12] = 0x81;
				t[13] = 0x00;
				t[14] = (uint8_t)(ports[i].vid >> 8);
				t[15] = (uint8_t)ports[i].vid;
				port_send(&ports[0], t, len + 4);
			}
		}
	}
	for (int i = 0; i < np; i++)
		close(ports[i].fd);
	return 0;
}
