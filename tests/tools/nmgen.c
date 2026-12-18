/*
 * nmgen - traffic generator for the netns test bench.
 *
 * Emits the discovery and redundancy protocols for which no small daemon is
 * available in the bench (LLDP, CDP, NetBIOS name registration, LLMNR, SSDP,
 * VRRP). This is a test tool: it sends packets on purpose and is never built
 * into netmirror itself.
 *
 *   nmgen lldp  -i IF --chassis MAC --port ID [--port-desc S] [--sysname S]
 *               [--sysdesc S] [--caps bridge,router,station] [--mgmt IP] [--pvid N]
 *   nmgen cdp   -i IF --devid S --port S [--platform S] [--software S]
 *               [--caps router,switch,host] [--mgmt IP] [--native-vlan N]
 *   nmgen vrrp  -i IF --vrid N --prio N --src IP --vip IP [--vip IP] [--v3]
 *   nmgen nbns  --name NAME --ip IP --bcast IP [--server]
 *   nmgen llmnr-query --name NAME
 *   nmgen llmnr-respond --name NAME --ip IP
 *   nmgen ssdp-notify --ip IP --uuid U --type T --location URL [--server S]
 *   nmgen ssdp-search --ip IP --type T
 *
 * Common options: --count N (0 = until killed, default 0), --interval SEC.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "util.h"

static volatile sig_atomic_t stop;
static void on_sig(int s)
{
	(void)s;
	stop = 1;
}

struct opts {
	const char *cmd, *ifname, *chassis, *port, *port_desc, *sysname, *sysdesc, *caps, *mgmt;
	const char *devid, *platform, *software, *src, *name, *ip, *bcast, *uuid, *type, *location;
	const char *server;
	const char *vip[8];
	int nvip, pvid, vrid, prio, v3, nbns_server, count;
	double interval;
};

static void usage(void)
{
	fprintf(stderr, "usage: nmgen lldp|cdp|vrrp|nbns|llmnr-query|llmnr-respond|ssdp-notify|"
			"ssdp-search [options]\n");
	exit(2);
}

/* ------------------------------------------------------------ buffers --- */

struct buf {
	uint8_t d[1600];
	size_t n;
};

static void put(struct buf *b, const void *p, size_t n)
{
	if (b->n + n > sizeof(b->d))
		nm_die("frame too large");
	memcpy(b->d + b->n, p, n);
	b->n += n;
}
static void put8(struct buf *b, unsigned v)
{
	uint8_t x = (uint8_t)v;
	put(b, &x, 1);
}
static void put16(struct buf *b, unsigned v)
{
	put8(b, v >> 8);
	put8(b, v);
}
static void put32(struct buf *b, uint32_t v)
{
	put16(b, v >> 16);
	put16(b, v & 0xffff);
}

static uint16_t csum(const uint8_t *p, size_t n, uint32_t sum)
{
	for (size_t i = 0; i + 1 < n; i += 2)
		sum += (uint32_t)(p[i] << 8 | p[i + 1]);
	if (n & 1)
		sum += (uint32_t)p[n - 1] << 8;
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (uint16_t)~sum;
}

static uint32_t ip_arg(const char *s)
{
	uint32_t ip;
	if (!s || parse_ip4(s, &ip) != 0)
		nm_die("bad IPv4 address: %s", s ? s : "(missing)");
	return ip;
}

/* ---------------------------------------------------------- L2 output --- */

struct l2 {
	int fd;
	int ifindex;
	uint8_t mac[6];
};

static void l2_open(struct l2 *l, const char *ifname)
{
	if (!ifname)
		nm_die("-i IF is required");
	l->fd = socket(AF_PACKET, SOCK_RAW, 0);
	if (l->fd < 0)
		nm_die("socket(AF_PACKET): %s", strerror(errno));
	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
	if (ioctl(l->fd, SIOCGIFINDEX, &ifr) < 0)
		nm_die("%s: %s", ifname, strerror(errno));
	l->ifindex = ifr.ifr_ifindex;
	if (ioctl(l->fd, SIOCGIFHWADDR, &ifr) < 0)
		nm_die("%s: %s", ifname, strerror(errno));
	memcpy(l->mac, ifr.ifr_hwaddr.sa_data, 6);
}

static void l2_send(struct l2 *l, const struct buf *b)
{
	struct sockaddr_ll sa;
	memset(&sa, 0, sizeof(sa));
	sa.sll_family = AF_PACKET;
	sa.sll_ifindex = l->ifindex;
	sa.sll_halen = 6;
	memcpy(sa.sll_addr, b->d, 6);
	if (sendto(l->fd, b->d, b->n, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		nm_warn("sendto: %s", strerror(errno));
}

/* --------------------------------------------------------------- LLDP --- */

static void lldp_tlv(struct buf *b, unsigned type, const void *v, size_t n)
{
	put16(b, (type << 9) | (unsigned)n);
	put(b, v, n);
}

static unsigned lldp_caps(const char *s)
{
	unsigned c = 0;
	if (!s)
		return 0;
	if (strstr(s, "repeater"))
		c |= 0x0002;
	if (strstr(s, "bridge"))
		c |= 0x0004;
	if (strstr(s, "ap"))
		c |= 0x0008;
	if (strstr(s, "router"))
		c |= 0x0010;
	if (strstr(s, "phone"))
		c |= 0x0020;
	if (strstr(s, "station"))
		c |= 0x0080;
	return c;
}

static void build_lldp(const struct opts *o, const struct l2 *l, struct buf *b)
{
	static const uint8_t dst[6] = { 0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e };
	uint8_t v[300], cm[6];
	if (!o->chassis || parse_mac(o->chassis, cm) != 0)
		nm_die("--chassis MAC is required");
	if (!o->port)
		nm_die("--port is required");
	b->n = 0;
	put(b, dst, 6);
	put(b, l->mac, 6);
	put16(b, 0x88cc);
	v[0] = 4; /* MAC address */
	memcpy(v + 1, cm, 6);
	lldp_tlv(b, 1, v, 7);
	size_t pl = strlen(o->port);
	if (pl > 200)
		pl = 200;
	v[0] = 5; /* interface name */
	memcpy(v + 1, o->port, pl);
	lldp_tlv(b, 2, v, pl + 1);
	put16(b, (3 << 9) | 2);
	put16(b, 120);
	if (o->port_desc)
		lldp_tlv(b, 4, o->port_desc, strnlen(o->port_desc, 255));
	if (o->sysname)
		lldp_tlv(b, 5, o->sysname, strnlen(o->sysname, 255));
	if (o->sysdesc)
		lldp_tlv(b, 6, o->sysdesc, strnlen(o->sysdesc, 255));
	if (o->caps) {
		unsigned c = lldp_caps(o->caps);
		v[0] = (uint8_t)(c >> 8);
		v[1] = (uint8_t)c;
		v[2] = (uint8_t)(c >> 8);
		v[3] = (uint8_t)c;
		lldp_tlv(b, 7, v, 4);
	}
	if (o->mgmt) {
		uint32_t ip = ip_arg(o->mgmt);
		size_t k = 0;
		v[k++] = 5; /* address string length: subtype + 4 bytes */
		v[k++] = 1; /* IPv4 */
		v[k++] = (uint8_t)(ip >> 24);
		v[k++] = (uint8_t)(ip >> 16);
		v[k++] = (uint8_t)(ip >> 8);
		v[k++] = (uint8_t)ip;
		v[k++] = 2; /* ifIndex */
		v[k++] = 0;
		v[k++] = 0;
		v[k++] = 0;
		v[k++] = 1;
		v[k++] = 0; /* OID length */
		lldp_tlv(b, 8, v, k);
	}
	if (o->pvid) {
		const uint8_t h[4] = { 0x00, 0x80, 0xc2, 0x01 };
		memcpy(v, h, 4);
		v[4] = (uint8_t)(o->pvid >> 8);
		v[5] = (uint8_t)o->pvid;
		lldp_tlv(b, 127, v, 6);
	}
	put16(b, 0);
	while (b->n < 60)
		put8(b, 0);
}

/* ---------------------------------------------------------------- CDP --- */

static void cdp_tlv(struct buf *b, unsigned type, const void *v, size_t n)
{
	put16(b, type);
	put16(b, (unsigned)n + 4);
	put(b, v, n);
}

static void build_cdp(const struct opts *o, const struct l2 *l, struct buf *b)
{
	static const uint8_t dst[6] = { 0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc };
	if (!o->devid || !o->port)
		nm_die("--devid and --port are required");
	struct buf c = { .n = 0 };
	put8(&c, 2);
	put8(&c, 180);
	put16(&c, 0); /* checksum, filled below */
	cdp_tlv(&c, 0x0001, o->devid, strnlen(o->devid, 255));
	if (o->mgmt) {
		uint32_t ip = ip_arg(o->mgmt);
		uint8_t v[13] = { 0, 0, 0, 1, 1, 1, 0xcc, 0, 4 };
		v[9] = (uint8_t)(ip >> 24);
		v[10] = (uint8_t)(ip >> 16);
		v[11] = (uint8_t)(ip >> 8);
		v[12] = (uint8_t)ip;
		cdp_tlv(&c, 0x0002, v, sizeof(v));
	}
	cdp_tlv(&c, 0x0003, o->port, strnlen(o->port, 255));
	if (o->caps) {
		uint32_t cp = 0;
		if (strstr(o->caps, "router"))
			cp |= 0x01;
		if (strstr(o->caps, "switch"))
			cp |= 0x08;
		if (strstr(o->caps, "host"))
			cp |= 0x10;
		uint8_t v[4] = { (uint8_t)(cp >> 24), (uint8_t)(cp >> 16), (uint8_t)(cp >> 8), (uint8_t)cp };
		cdp_tlv(&c, 0x0004, v, 4);
	}
	if (o->software)
		cdp_tlv(&c, 0x0005, o->software, strnlen(o->software, 255));
	if (o->platform)
		cdp_tlv(&c, 0x0006, o->platform, strnlen(o->platform, 255));
	if (o->pvid) {
		uint8_t v[2] = { (uint8_t)(o->pvid >> 8), (uint8_t)o->pvid };
		cdp_tlv(&c, 0x000a, v, 2);
	}
	uint16_t ck = csum(c.d, c.n, 0);
	c.d[2] = (uint8_t)(ck >> 8);
	c.d[3] = (uint8_t)ck;

	b->n = 0;
	put(b, dst, 6);
	put(b, l->mac, 6);
	put16(b, (unsigned)c.n + 8);
	const uint8_t snap[8] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x20, 0x00 };
	put(b, snap, 8);
	put(b, c.d, c.n);
	while (b->n < 60)
		put8(b, 0);
}

/* --------------------------------------------------------------- VRRP --- */

static void build_vrrp(const struct opts *o, struct buf *b)
{
	if (o->vrid < 1 || o->vrid > 255 || !o->nvip)
		nm_die("--vrid 1..255 and at least one --vip are required");
	uint32_t src = ip_arg(o->src);
	uint8_t vmac[6] = { 0x00, 0x00, 0x5e, 0x00, 0x01, (uint8_t)o->vrid };
	const uint8_t dst[6] = { 0x01, 0x00, 0x5e, 0x00, 0x00, 0x12 };
	struct buf v = { .n = 0 };
	put8(&v, (o->v3 ? 0x30 : 0x20) | 1);
	put8(&v, (unsigned)o->vrid);
	put8(&v, (unsigned)o->prio);
	put8(&v, (unsigned)o->nvip);
	if (o->v3) {
		unsigned cs = (unsigned)(o->interval * 100);
		put16(&v, cs & 0x0fff);
	} else {
		put8(&v, 0); /* no authentication */
		put8(&v, o->interval >= 1 ? (unsigned)o->interval : 1);
	}
	put16(&v, 0);
	for (int i = 0; i < o->nvip; i++)
		put32(&v, ip_arg(o->vip[i]));
	if (!o->v3) {
		put32(&v, 0);
		put32(&v, 0);
	}
	uint32_t sum = 0;
	if (o->v3) { /* RFC 5798: pseudo-header checksum for IPv4 too */
		sum += src >> 16;
		sum += src & 0xffff;
		sum += 0xe000;
		sum += 0x0012;
		sum += 112;
		sum += (uint32_t)v.n;
	}
	uint16_t ck = csum(v.d, v.n, sum);
	v.d[6] = (uint8_t)(ck >> 8);
	v.d[7] = (uint8_t)ck;

	b->n = 0;
	put(b, dst, 6);
	put(b, vmac, 6);
	put16(b, 0x0800);
	struct buf ip = { .n = 0 };
	put8(&ip, 0x45);
	put8(&ip, 0xc0);
	put16(&ip, 20 + (unsigned)v.n);
	put16(&ip, 0);
	put16(&ip, 0);
	put8(&ip, 255);
	put8(&ip, 112);
	put16(&ip, 0);
	put32(&ip, src);
	put32(&ip, 0xe0000012u);
	ck = csum(ip.d, ip.n, 0);
	ip.d[10] = (uint8_t)(ck >> 8);
	ip.d[11] = (uint8_t)ck;
	put(b, ip.d, ip.n);
	put(b, v.d, v.n);
	while (b->n < 60)
		put8(b, 0);
}

/* ------------------------------------------------------- UDP helpers --- */

static int udp_sock(const char *bind_ip, uint16_t port, int bcast)
{
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		nm_die("socket: %s", strerror(errno));
	int one = 1;
	if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0)
		nm_die("SO_REUSEADDR: %s", strerror(errno));
	if (bcast && setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one)) < 0)
		nm_die("SO_BROADCAST: %s", strerror(errno));
	unsigned char ttl = 1;
	if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl)) < 0)
		nm_die("IP_MULTICAST_TTL: %s", strerror(errno));
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = bind_ip ? htonl(ip_arg(bind_ip)) : htonl(INADDR_ANY);
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		nm_die("bind %s:%u: %s", bind_ip ? bind_ip : "*", port, strerror(errno));
	if (bind_ip) {
		struct in_addr ia = { .s_addr = htonl(ip_arg(bind_ip)) };
		if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &ia, sizeof(ia)) < 0)
			nm_die("IP_MULTICAST_IF: %s", strerror(errno));
	}
	return fd;
}

static void udp_send(int fd, uint32_t dst, uint16_t port, const void *p, size_t n)
{
	struct sockaddr_in sa;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(port);
	sa.sin_addr.s_addr = htonl(dst);
	if (sendto(fd, p, n, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0)
		nm_warn("sendto: %s", strerror(errno));
}

static void join(int fd, uint32_t group, const char *ifip)
{
	struct ip_mreq mr;
	mr.imr_multiaddr.s_addr = htonl(group);
	mr.imr_interface.s_addr = htonl(ip_arg(ifip));
	if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr, sizeof(mr)) < 0)
		nm_die("IP_ADD_MEMBERSHIP: %s", strerror(errno));
}

/* --------------------------------------------------------------- NBNS --- */

static void nb_encode(struct buf *b, const char *name, unsigned suffix)
{
	char n[16];
	memset(n, ' ', 15);
	size_t l = strlen(name);
	for (size_t i = 0; i < l && i < 15; i++)
		n[i] = (char)(name[i] >= 'a' && name[i] <= 'z' ? name[i] - 32 : name[i]);
	n[15] = (char)suffix;
	put8(b, 32);
	for (int i = 0; i < 16; i++) {
		put8(b, 'A' + (((uint8_t)n[i]) >> 4));
		put8(b, 'A' + (((uint8_t)n[i]) & 15));
	}
	put8(b, 0);
}

static void build_nbns(const struct opts *o, unsigned suffix, uint16_t id, struct buf *b)
{
	b->n = 0;
	put16(b, id);
	put16(b, 0x2910); /* registration request, RD, broadcast */
	put16(b, 1);
	put16(b, 0);
	put16(b, 0);
	put16(b, 1);
	nb_encode(b, o->name, suffix);
	put16(b, 0x0020);
	put16(b, 1);
	put16(b, 0xc00c);
	put16(b, 0x0020);
	put16(b, 1);
	put32(b, 300000);
	put16(b, 6);
	put16(b, 0x0000); /* B-node, unique */
	put32(b, ip_arg(o->ip));
}

/* -------------------------------------------------------------- LLMNR --- */

static void dns_name(struct buf *b, const char *name)
{
	const char *p = name;
	while (*p) {
		const char *d = strchr(p, '.');
		size_t l = d ? (size_t)(d - p) : strlen(p);
		if (l > 63)
			nm_die("label too long");
		put8(b, (unsigned)l);
		put(b, p, l);
		p += l;
		if (*p == '.')
			p++;
	}
	put8(b, 0);
}

static void build_llmnr_query(const char *name, uint16_t id, struct buf *b)
{
	b->n = 0;
	put16(b, id);
	put16(b, 0);
	put16(b, 1);
	put16(b, 0);
	put16(b, 0);
	put16(b, 0);
	dns_name(b, name);
	put16(b, 1);
	put16(b, 1);
}

/* --------------------------------------------------------------- SSDP --- */

static void build_ssdp_notify(const struct opts *o, struct buf *b)
{
	char t[1200];
	int n = snprintf(t, sizeof(t),
			 "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
			 "CACHE-CONTROL: max-age=1800\r\nLOCATION: %s\r\nNT: %s\r\n"
			 "NTS: ssdp:alive\r\nSERVER: %s\r\nUSN: uuid:%s::%s\r\n\r\n",
			 o->location, o->type, o->server ? o->server : "Linux/6.1 UPnP/1.0 nmgen/1.0",
			 o->uuid, o->type);
	if (n < 0 || (size_t)n >= sizeof(t))
		nm_die("SSDP message too long");
	b->n = 0;
	put(b, t, (size_t)n);
}

static void build_ssdp_search(const struct opts *o, struct buf *b)
{
	char t[600];
	int n = snprintf(t, sizeof(t),
			 "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
			 "MAN: \"ssdp:discover\"\r\nMX: 2\r\nST: %s\r\n\r\n",
			 o->type);
	if (n < 0 || (size_t)n >= sizeof(t))
		nm_die("SSDP message too long");
	b->n = 0;
	put(b, t, (size_t)n);
}

/* --------------------------------------------------------------- main --- */

static void nap(double s)
{
	struct timespec ts = { (time_t)s, (long)((s - (double)(time_t)s) * 1e9) };
	while (!stop && nanosleep(&ts, &ts) < 0 && errno == EINTR)
		;
}

static int llmnr_respond(const struct opts *o)
{
	if (!o->name || !o->ip)
		nm_die("--name and --ip are required");
	uint32_t me = ip_arg(o->ip);
	int fd = udp_sock(NULL, 5355, 0);
	join(fd, 0xe00000fcu, o->ip);
	unsigned answered = 0;
	while (!stop && (!o->count || answered < (unsigned)o->count)) {
		struct pollfd pf = { .fd = fd, .events = POLLIN };
		int r = poll(&pf, 1, 500);
		if (r <= 0)
			continue;
		uint8_t q[512];
		struct sockaddr_in from;
		socklen_t fl = sizeof(from);
		ssize_t n = recvfrom(fd, q, sizeof(q), 0, (struct sockaddr *)&from, &fl);
		if (n < 12 + 5 || (q[2] & 0x80))
			continue;
		/* compare the first label of the question with our name */
		size_t l = q[12];
		if (l == 0 || 13 + l > (size_t)n || l != strlen(o->name) ||
		    strncasecmp((const char *)q + 13, o->name, l) || q[13 + l] != 0 || 13 + l + 5 > (size_t)n)
			continue;
		struct buf b = { .n = 0 };
		put(&b, q, 2);
		put16(&b, 0x8000);
		put16(&b, 1);
		put16(&b, 1);
		put16(&b, 0);
		put16(&b, 0);
		put(&b, q + 12, l + 2 + 4);
		put16(&b, 0xc00c);
		put16(&b, 1);
		put16(&b, 1);
		put32(&b, 30);
		put16(&b, 4);
		put32(&b, me);
		if (sendto(fd, b.d, b.n, 0, (struct sockaddr *)&from, fl) < 0)
			nm_warn("sendto: %s", strerror(errno));
		answered++;
	}
	close(fd);
	return 0;
}

int main(int argc, char **argv)
{
	struct opts o;
	memset(&o, 0, sizeof(o));
	o.interval = 2;
	o.prio = 100;
	if (argc < 2)
		usage();
	o.cmd = argv[1];
	for (int i = 2; i < argc; i++) {
		const char *a = argv[i];
#define ARG(flag, field)                               \
	if (!strcmp(a, flag)) {                        \
		if (i + 1 >= argc)                     \
			usage();                       \
		o.field = argv[++i];                   \
		continue;                              \
	}
		ARG("-i", ifname)
		ARG("--chassis", chassis)
		ARG("--port", port)
		ARG("--port-desc", port_desc)
		ARG("--sysname", sysname)
		ARG("--sysdesc", sysdesc)
		ARG("--caps", caps)
		ARG("--mgmt", mgmt)
		ARG("--devid", devid)
		ARG("--platform", platform)
		ARG("--software", software)
		ARG("--src", src)
		ARG("--name", name)
		ARG("--ip", ip)
		ARG("--bcast", bcast)
		ARG("--uuid", uuid)
		ARG("--type", type)
		ARG("--location", location)
		ARG("--server", server)
#undef ARG
		if (i + 1 < argc && (!strcmp(a, "--pvid") || !strcmp(a, "--native-vlan"))) {
			o.pvid = atoi(argv[++i]);
		} else if (i + 1 < argc && !strcmp(a, "--vrid")) {
			o.vrid = atoi(argv[++i]);
		} else if (i + 1 < argc && !strcmp(a, "--prio")) {
			o.prio = atoi(argv[++i]);
		} else if (i + 1 < argc && !strcmp(a, "--count")) {
			o.count = atoi(argv[++i]);
		} else if (i + 1 < argc && !strcmp(a, "--interval")) {
			o.interval = atof(argv[++i]);
		} else if (i + 1 < argc && !strcmp(a, "--vip")) {
			if (o.nvip >= 8)
				nm_die("too many --vip");
			o.vip[o.nvip++] = argv[++i];
		} else if (!strcmp(a, "--v3")) {
			o.v3 = 1;
		} else if (!strcmp(a, "--file-server")) {
			o.nbns_server = 1;
		} else {
			nm_err("unknown option: %s", a);
			usage();
		}
	}
	if (o.interval <= 0)
		o.interval = 1;
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_sig;
	sigaction(SIGINT, &sa, NULL);
	sigaction(SIGTERM, &sa, NULL);

	if (!strcmp(o.cmd, "llmnr-respond"))
		return llmnr_respond(&o);

	struct l2 l;
	int fd = -1;
	struct buf b;
	uint32_t dst = 0;
	uint16_t dport = 0;
	int is_l2 = 0;
	if (!strcmp(o.cmd, "lldp") || !strcmp(o.cmd, "cdp") || !strcmp(o.cmd, "vrrp")) {
		l2_open(&l, o.ifname);
		is_l2 = 1;
	} else if (!strcmp(o.cmd, "nbns")) {
		if (!o.name || !o.ip || !o.bcast)
			nm_die("--name, --ip and --bcast are required");
		fd = udp_sock(o.ip, 137, 1);
		dst = ip_arg(o.bcast);
		dport = 137;
	} else if (!strcmp(o.cmd, "llmnr-query")) {
		if (!o.name)
			nm_die("--name is required");
		fd = udp_sock(o.ip, 0, 0);
		dst = 0xe00000fcu;
		dport = 5355;
	} else if (!strcmp(o.cmd, "ssdp-notify") || !strcmp(o.cmd, "ssdp-search")) {
		if (!o.type || (!strcmp(o.cmd, "ssdp-notify") && (!o.uuid || !o.location)))
			nm_die("--type (and --uuid, --location for notify) are required");
		fd = udp_sock(o.ip, !strcmp(o.cmd, "ssdp-notify") ? 1900 : 0, 0);
		dst = 0xeffffffau;
		dport = 1900;
	} else {
		usage();
	}

	uint16_t id = (uint16_t)getpid();
	for (int sent = 0; !stop && (!o.count || sent < o.count); sent++) {
		if (!strcmp(o.cmd, "lldp")) {
			build_lldp(&o, &l, &b);
		} else if (!strcmp(o.cmd, "cdp")) {
			build_cdp(&o, &l, &b);
		} else if (!strcmp(o.cmd, "vrrp")) {
			build_vrrp(&o, &b);
		} else if (!strcmp(o.cmd, "nbns")) {
			build_nbns(&o, 0x00, id++, &b);
			udp_send(fd, dst, dport, b.d, b.n);
			if (o.nbns_server) {
				build_nbns(&o, 0x20, id++, &b);
				udp_send(fd, dst, dport, b.d, b.n);
			}
			nap(o.interval);
			continue;
		} else if (!strcmp(o.cmd, "llmnr-query")) {
			build_llmnr_query(o.name, id++, &b);
		} else if (!strcmp(o.cmd, "ssdp-notify")) {
			build_ssdp_notify(&o, &b);
		} else {
			build_ssdp_search(&o, &b);
		}
		if (is_l2)
			l2_send(&l, &b);
		else
			udp_send(fd, dst, dport, b.d, b.n);
		nap(o.interval);
	}
	if (is_l2)
		close(l.fd);
	else
		close(fd);
	return 0;
}
