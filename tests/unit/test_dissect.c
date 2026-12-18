/* Dissector unit tests on hand-built frames (tests/unit/vectors.h) plus
 * truncation sweeps and malformed variants. */
#include "t.h"
#include "vectors.h"

#include "dissect/dissect.h"
#include "util.h"

#include <stdlib.h>

static uint8_t B[2048];

static size_t load(const char *h)
{
	return hex(B, sizeof(B), h);
}

/* Returns the L3 payload of the frame in B. */
static const uint8_t *l3(size_t n, size_t *plen, uint16_t *etype)
{
	struct nm_eth e;
	*plen = 0;
	*etype = 0;
	if (nm_eth_parse(B, n, &e) != 0)
		return NULL;
	*plen = e.payload_len;
	*etype = e.ethertype;
	return B + e.payload_off;
}

/* Returns the UDP payload of an IPv4/UDP frame in B. */
static const uint8_t *udp_payload(size_t n, size_t *plen)
{
	size_t l;
	uint16_t et;
	const uint8_t *p = l3(n, &l, &et);
	struct nm_ip4 ip;
	struct nm_udp u;
	*plen = 0;
	if (!p || et != ETH_P_IPV4 || nm_ip4_parse(p, l, &ip) != 0)
		return NULL;
	p += ip.payload_off;
	if (nm_udp_parse(p, ip.payload_len, &u) != 0)
		return NULL;
	*plen = u.payload_len;
	return p + u.payload_off;
}

static uint32_t ip4(const char *s)
{
	uint32_t a = 0;
	if (parse_ip4(s, &a) != 0)
		abort();
	return a;
}

/* ---------------------------------------------------------------- L2 --- */

static void t_eth_arp(void)
{
	size_t n = load(H_ARP);
	struct nm_eth e;
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK_EQ(e.ethertype, ETH_P_ARP);
	CHECK_EQ(e.ntags, 0);
	CHECK_EQ(e.payload_off, 14);
	struct nm_arp a;
	CHECK_EQ(nm_arp_parse(B + 14, n - 14, &a), 0);
	CHECK_EQ(a.op, 1);
	CHECK_EQ(a.spa, ip4("192.168.1.20"));
	CHECK_EQ(a.tpa, ip4("192.168.1.1"));
	CHECK_EQ(a.sha[5], 0x55);
	TRUNCATION_SWEEP(B + 14, 28, CHECK_EQ(nm_arp_parse(P, N, &a), -1));
	TRUNCATION_SWEEP(B, 14, CHECK_EQ(nm_eth_parse(P, N, &e), -1));
	/* wrong hardware length */
	B[14 + 4] = 8;
	CHECK_EQ(nm_arp_parse(B + 14, n - 14, &a), -1);
}

static void t_eth_vlan(void)
{
	size_t n = load(H_VLAN_ARP);
	struct nm_eth e;
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK_EQ(e.ntags, 1);
	CHECK_EQ(e.tag[0].vid, 10);
	CHECK_EQ(e.tag[0].pcp, 3);
	CHECK_EQ(e.ethertype, ETH_P_ARP);
	CHECK_EQ(e.payload_off, 18);
	struct nm_arp a;
	CHECK_EQ(nm_arp_parse(B + e.payload_off, e.payload_len, &a), 0);
	CHECK_EQ(a.op, 2);
	TRUNCATION_SWEEP(B, 18, CHECK_EQ(nm_eth_parse(P, N, &e), -1));

	n = load(H_QINQ);
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK_EQ(e.ntags, 2);
	CHECK_EQ(e.tag[0].tpid, ETH_P_8021AD);
	CHECK_EQ(e.tag[0].vid, 100);
	CHECK_EQ(e.tag[1].vid, 20);
	CHECK_EQ(e.ethertype, ETH_P_IPV4);
	/* three stacked tags are refused */
	uint8_t t3[64];
	memcpy(t3, B, 12);
	hex(t3 + 12, 52, "8100 0001 8100 0002 8100 0003 0800");
	CHECK_EQ(nm_eth_parse(t3, 26, &e), -1);
}

static void t_dot1q(void)
{
	uint8_t t[4] = { 0xe0, 0x64, 0x08, 0x00 };
	struct nm_dot1q q;
	CHECK_EQ(nm_dot1q_parse(t, 4, 0x8100, &q), 0);
	CHECK_EQ(q.pcp, 7);
	CHECK_EQ(q.vid, 100);
	CHECK_EQ(q.inner_type, 0x0800);
	CHECK_EQ(nm_dot1q_parse(t, 3, 0x8100, &q), -1);
	CHECK_EQ(nm_dot1q_parse(NULL, 0, 0x8100, &q), -1);
}

static void t_stp(void)
{
	size_t n = load(H_STP);
	struct nm_eth e;
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK(e.llc);
	CHECK_EQ(e.dsap, 0x42);
	struct nm_stp s;
	CHECK_EQ(nm_stp_parse(B + e.payload_off, e.payload_len, &s), 0);
	CHECK_EQ(s.type, 0);
	CHECK_EQ(s.root_prio, 32768);
	CHECK_EQ(s.root_mac[5], 1);
	CHECK_EQ(s.bridge_mac[5], 2);
	CHECK_EQ(s.root_cost, 4);
	CHECK_EQ(s.port_id, 0x8001);
	CHECK_EQ(s.hello, 2 * 256);
	TRUNCATION_SWEEP(B + e.payload_off, 35, CHECK_EQ(nm_stp_parse(P, N, &s), -1));

	n = load(H_RSTP);
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK_EQ(nm_stp_parse(B + e.payload_off, e.payload_len, &s), 0);
	CHECK_EQ(s.version, 2);
	CHECK_EQ(s.type, 2);
	CHECK_EQ(s.root_prio, 4096);
	CHECK_EQ(s.root_cost, 20000);

	uint8_t tcn[4] = { 0, 0, 0, 0x80 };
	CHECK_EQ(nm_stp_parse(tcn, 4, &s), 0);
	CHECK_EQ(s.type, 0x80);
	uint8_t bad[4] = { 0, 1, 0, 0 };
	CHECK_EQ(nm_stp_parse(bad, 4, &s), -1);
}

static void t_lldp(void)
{
	size_t n = load(H_LLDP);
	struct nm_eth e;
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK_EQ(e.ethertype, ETH_P_LLDP);
	struct nm_lldp l;
	CHECK_EQ(nm_lldp_parse(B + e.payload_off, e.payload_len, &l), 0);
	CHECK_STR(l.chassis_str, "02:00:00:00:00:02");
	CHECK_STR(l.port_str, "eth1");
	CHECK_EQ(l.ttl, 120);
	CHECK_STR(l.sysname, "sw-floor1");
	CHECK_STR(l.sysdesc, "Linux switch");
	CHECK(l.caps & LLDP_CAP_BRIDGE);
	CHECK(l.caps & LLDP_CAP_ROUTER);
	CHECK(l.caps_enabled & LLDP_CAP_BRIDGE);
	CHECK(!(l.caps_enabled & LLDP_CAP_ROUTER));
	CHECK(l.has_mgmt4);
	CHECK_EQ(l.mgmt4, ip4("192.168.1.2"));
	CHECK(l.has_pvid);
	CHECK_EQ(l.pvid, 10);
	/* Any prefix shorter than chassis+port TLVs must fail. */
	TRUNCATION_SWEEP(B + e.payload_off, 15, CHECK_EQ(nm_lldp_parse(P, N, &l), -1));
	TRUNCATION_SWEEP(B + e.payload_off, e.payload_len, (void)nm_lldp_parse(P, N, &l));
	/* TLV length beyond the buffer */
	uint8_t bad[] = { 0x02, 0x07, 0x04, 1, 2, 3 };
	CHECK_EQ(nm_lldp_parse(bad, sizeof(bad), &l), -1);
}

static void t_cdp(void)
{
	size_t n = load(H_CDP);
	struct nm_eth e;
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	CHECK(e.snap);
	CHECK_EQ(e.snap_oui, 0x00000c);
	CHECK_EQ(e.snap_pid, 0x2000);
	struct nm_cdp c;
	CHECK_EQ(nm_cdp_parse(B + e.payload_off, e.payload_len, &c), 0);
	CHECK_EQ(c.version, 2);
	CHECK_EQ(c.ttl, 180);
	CHECK_STR(c.devid, "sw-core");
	CHECK_STR(c.portid, "GigabitEthernet0/1");
	CHECK_STR(c.platform, "cisco WS-C2960");
	CHECK_EQ(c.naddr, 1);
	CHECK_EQ(c.addr[0], ip4("192.168.1.2"));
	CHECK(c.caps & CDP_CAP_SWITCH);
	CHECK(c.has_native_vlan);
	CHECK_EQ(c.native_vlan, 1);
	TRUNCATION_SWEEP(B + e.payload_off, e.payload_len, (void)nm_cdp_parse(P, N, &c));
	uint8_t bad[] = { 2, 180, 0, 0, 0, 1, 0, 2 }; /* TLV length < 4 */
	CHECK_EQ(nm_cdp_parse(bad, sizeof(bad), &c), -1);
}

/* ---------------------------------------------------------------- L3 --- */

static void t_ip4_udp(void)
{
	size_t n = load(H_QINQ);
	struct nm_eth e;
	CHECK_EQ(nm_eth_parse(B, n, &e), 0);
	struct nm_ip4 ip;
	CHECK_EQ(nm_ip4_parse(B + e.payload_off, e.payload_len, &ip), 0);
	CHECK_EQ(ip.src, ip4("10.1.1.1"));
	CHECK_EQ(ip.dst, ip4("10.1.1.2"));
	CHECK_EQ(ip.ttl, 64);
	CHECK_EQ(ip.proto, 17);
	CHECK_EQ(ip.payload_len, 10);
	struct nm_udp u;
	CHECK_EQ(nm_udp_parse(B + e.payload_off + 20, ip.payload_len, &u), 0);
	CHECK_EQ(u.sport, 1234);
	CHECK_EQ(u.dport, 5678);
	CHECK_EQ(u.payload_len, 2);
	TRUNCATION_SWEEP(B + e.payload_off, 20, CHECK_EQ(nm_ip4_parse(P, N, &ip), -1));
	TRUNCATION_SWEEP(B + e.payload_off + 20, 8, CHECK_EQ(nm_udp_parse(P, N, &u), -1));
	/* truncated capture: header complete, payload short */
	CHECK_EQ(nm_ip4_parse(B + e.payload_off, 24, &ip), 0);
	CHECK(ip.truncated);
	CHECK_EQ(ip.payload_len, 4);
	/* bad IHL */
	uint8_t hdr[20];
	memcpy(hdr, B + e.payload_off, 20);
	hdr[0] = 0x44;
	CHECK_EQ(nm_ip4_parse(hdr, 20, &ip), -1);
	hdr[0] = 0x46; /* options run past the buffer */
	CHECK_EQ(nm_ip4_parse(hdr, 20, &ip), -1);
	/* UDP length < 8 */
	uint8_t ub[8] = { 0, 1, 0, 2, 0, 4, 0, 0 };
	CHECK_EQ(nm_udp_parse(ub, 8, &u), -1);
}

static void t_tcp(void)
{
	size_t n = load(H_TCP_SYN);
	size_t l;
	uint16_t et;
	const uint8_t *p = l3(n, &l, &et);
	struct nm_ip4 ip;
	CHECK_EQ(nm_ip4_parse(p, l, &ip), 0);
	CHECK(ip.df);
	struct nm_tcp t;
	CHECK_EQ(nm_tcp_parse(p + 20, ip.payload_len, &t), 0);
	CHECK_EQ(t.sport, 45000);
	CHECK_EQ(t.dport, 443);
	CHECK_EQ(t.flags, TCP_SYN);
	CHECK_EQ(t.window, 64240);
	CHECK(t.has_mss);
	CHECK_EQ(t.mss, 1460);
	CHECK(t.sack_ok);
	CHECK(t.has_ts);
	CHECK_EQ(t.tsval, 123456);
	CHECK(t.has_ws);
	CHECK_EQ(t.wscale, 7);
	CHECK_STR(t.optsig, "M,S,T,N,W");
	TRUNCATION_SWEEP(p + 20, 40, CHECK_EQ(nm_tcp_parse(P, N, &t), -1));
	/* option length 0 */
	uint8_t bad[24] = { 0, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0x60, 0x02, 0, 1, 0, 0, 0, 0, 2, 0, 0, 0 };
	CHECK_EQ(nm_tcp_parse(bad, 24, &t), -1);
}

static void t_ip6_ndp(void)
{
	size_t n = load(H_RA);
	size_t l;
	uint16_t et;
	const uint8_t *p = l3(n, &l, &et);
	CHECK_EQ(et, ETH_P_IPV6);
	struct nm_ip6 ip;
	CHECK_EQ(nm_ip6_parse(p, l, &ip), 0);
	CHECK_EQ(ip.proto, 58);
	CHECK_EQ(ip.hlim, 255);
	CHECK(ip6_is_linklocal(ip.src));
	struct nm_icmp6 ic;
	CHECK_EQ(nm_icmp6_parse(p + ip.payload_off, ip.payload_len, &ic), 0);
	CHECK_EQ(ic.type, ICMP6_RA);
	CHECK_EQ(ic.router_lifetime, 1800);
	CHECK_EQ(ic.ra_flags & 0xc0, 0x40);
	CHECK(ic.has_slla);
	CHECK_EQ(ic.slla[0], 0xaa);
	CHECK_EQ(ic.mtu, 1500);
	CHECK_EQ(ic.nprefix, 1);
	CHECK_EQ(ic.prefix[0].plen, 64);
	CHECK_EQ(ic.prefix[0].prefix[0], 0x20);
	CHECK_EQ(ic.prefix[0].prefix[3], 0xb8);
	CHECK_EQ(ic.nrdnss, 1);
	CHECK_EQ(ic.rdnss[0][15], 1);
	TRUNCATION_SWEEP(p, 40, CHECK_EQ(nm_ip6_parse(P, N, &ip), -1));
	TRUNCATION_SWEEP(p + 40, ip.payload_len, (void)nm_icmp6_parse(P, N, &ic));
	/* zero-length option must not loop */
	uint8_t zo[24] = { 134, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
	CHECK_EQ(nm_icmp6_parse(zo, sizeof(zo), &ic), -1);

	n = load(H_NS_HBH);
	p = l3(n, &l, &et);
	CHECK_EQ(nm_ip6_parse(p, l, &ip), 0);
	CHECK_EQ(ip.proto, 58); /* hop-by-hop header was skipped */
	CHECK_EQ(ip.payload_off, 48);
	CHECK_EQ(nm_icmp6_parse(p + ip.payload_off, ip.payload_len, &ic), 0);
	CHECK_EQ(ic.type, ICMP6_NS);
	CHECK_EQ(ic.target[15], 1);
	CHECK(ic.has_slla);
}

static void t_ospf(void)
{
	size_t n = load(H_OSPF);
	size_t l;
	uint16_t et;
	const uint8_t *p = l3(n, &l, &et);
	struct nm_ip4 ip;
	CHECK_EQ(nm_ip4_parse(p, l, &ip), 0);
	CHECK_EQ(ip.proto, 89);
	struct nm_ospf o;
	CHECK_EQ(nm_ospf_parse(p + 20, ip.payload_len, &o), 0);
	CHECK_EQ(o.type, 1);
	CHECK_EQ(o.router_id, ip4("1.1.1.1"));
	CHECK_EQ(o.area_id, 0);
	CHECK_EQ(o.mask, ip4("255.255.255.0"));
	CHECK_EQ(o.hello_int, 10);
	CHECK_EQ(o.dead_int, 40);
	CHECK_EQ(o.dr, ip4("10.0.0.1"));
	CHECK_EQ(o.bdr, ip4("10.0.0.2"));
	CHECK_EQ(o.nnbr, 1);
	CHECK_EQ(o.nbr[0], ip4("2.2.2.2"));
	TRUNCATION_SWEEP(p + 20, 44, CHECK_EQ(nm_ospf_parse(P, N, &o), -1));
}

static void t_vrrp(void)
{
	size_t n = load(H_VRRP2);
	size_t l;
	uint16_t et;
	const uint8_t *p = l3(n, &l, &et);
	struct nm_ip4 ip;
	CHECK_EQ(nm_ip4_parse(p, l, &ip), 0);
	struct nm_vrrp v;
	CHECK_EQ(nm_vrrp_parse(p + 20, ip.payload_len, 0, &v), 0);
	CHECK_EQ(v.version, 2);
	CHECK_EQ(v.vrid, 10);
	CHECK_EQ(v.prio, 150);
	CHECK_EQ(v.nip, 1);
	CHECK_EQ(v.ip4[0], ip4("10.0.0.254"));
	CHECK_EQ(v.adv_int, 1);
	TRUNCATION_SWEEP(p + 20, 12, CHECK_EQ(nm_vrrp_parse(P, N, 0, &v), -1));

	n = load(H_VRRP3);
	p = l3(n, &l, &et);
	CHECK_EQ(nm_ip4_parse(p, l, &ip), 0);
	CHECK_EQ(nm_vrrp_parse(p + 20, ip.payload_len, 0, &v), 0);
	CHECK_EQ(v.version, 3);
	CHECK_EQ(v.vrid, 11);
	CHECK_EQ(v.nip, 2);
	CHECK_EQ(v.ip4[1], ip4("10.0.0.252"));
	CHECK_EQ(v.adv_int, 100);
	/* count larger than the data */
	uint8_t bad[] = { 0x31, 1, 100, 5, 0, 100, 0, 0, 10, 0, 0, 1 };
	CHECK_EQ(nm_vrrp_parse(bad, sizeof(bad), 0, &v), -1);
}

/* --------------------------------------------------------- application --- */

static void t_dhcp(void)
{
	size_t n = load(H_DHCP_ACK), l;
	const uint8_t *p = udp_payload(n, &l);
	CHECK(p != NULL);
	struct nm_dhcp d;
	CHECK_EQ(nm_dhcp_parse(p, l, &d), 0);
	CHECK_EQ(d.op, 2);
	CHECK_EQ(d.msgtype, DHCP_ACK);
	CHECK_EQ(d.xid, 0x12345678);
	CHECK_EQ(d.yiaddr, ip4("192.168.1.20"));
	CHECK(d.has_mask);
	CHECK_EQ(d.mask, ip4("255.255.255.0"));
	CHECK_EQ(d.nrouters, 1);
	CHECK_EQ(d.routers[0], ip4("192.168.1.1"));
	CHECK_EQ(d.ndns, 2);
	CHECK_EQ(d.dns[1], ip4("9.9.9.9"));
	CHECK(d.has_server_id);
	CHECK_EQ(d.server_id, ip4("192.168.1.1"));
	CHECK_EQ(d.lease, 43200);
	CHECK_STR(d.domain, "home.lan");
	CHECK_STR(d.hostname, "nas-wd");
	CHECK_EQ(d.chaddr[5], 0x55);
	TRUNCATION_SWEEP(p, 240, CHECK_EQ(nm_dhcp_parse(P, N, &d), -1));
	TRUNCATION_SWEEP(p, l, (void)nm_dhcp_parse(P, N, &d));

	n = load(H_DHCP_REQ);
	p = udp_payload(n, &l);
	CHECK_EQ(nm_dhcp_parse(p, l, &d), 0);
	CHECK_EQ(d.msgtype, DHCP_REQUEST);
	CHECK(d.has_req_ip);
	CHECK_EQ(d.req_ip, ip4("192.168.1.20"));
	CHECK_STR(d.hostname, "laptop");
	CHECK_STR(d.vendor, "MSFT 5.0");
	CHECK_STR(d.fqdn, "laptop.home");
	CHECK_EQ(d.nprl, 7);
	CHECK_EQ(d.prl[1], 121);
	/* bad magic cookie */
	uint8_t *c = malloc(l);
	memcpy(c, p, l);
	c[236] = 0;
	CHECK_EQ(nm_dhcp_parse(c, l, &d), -1);
	free(c);
}

static void t_dns(void)
{
	size_t n = load(H_DNS_RESP), l;
	const uint8_t *p = udp_payload(n, &l);
	static struct nm_dns d;
	CHECK_EQ(nm_dns_parse(p, l, &d), 0);
	CHECK_EQ(d.id, 0xbeef);
	CHECK_EQ(d.qr, 1);
	CHECK_EQ(d.nrr, 3);
	CHECK_STR(d.rr[0].name, "www.example.com");
	CHECK_EQ(d.rr[0].section, DNS_SEC_QD);
	CHECK_EQ(d.rr[1].type, DNS_CNAME);
	CHECK_STR(d.rr[1].d.target, "example.com");
	CHECK_EQ(d.rr[2].type, DNS_A);
	CHECK_EQ(d.rr[2].d.a, ip4("93.184.216.34"));
	CHECK_EQ(d.rr[2].ttl, 300);
	TRUNCATION_SWEEP(p, l, CHECK_EQ(nm_dns_parse(P, N, &d), -1));

	n = load(H_DNS_PTR);
	p = udp_payload(n, &l);
	CHECK_EQ(nm_dns_parse(p, l, &d), 0);
	CHECK_EQ(d.aa, 1);
	CHECK_STR(d.rr[1].d.target, "nas-wd.home.lan");

	/* compression: answer name points to the question name */
	uint8_t m[64];
	size_t ml = hex(m, sizeof(m),
			"0001 8180 0001 0001 0000 0000"
			"04 68 6f 73 74 03 6c 61 6e 00 0001 0001"   /* host.lan A IN */
			"c0 0c 0001 0001 0000 003c 0004 c0 a8 01 05");
	CHECK_EQ(nm_dns_parse(m, ml, &d), 0);
	CHECK_EQ(d.nrr, 2);
	CHECK_STR(d.rr[1].name, "host.lan");
	CHECK_EQ(d.rr[1].d.a, ip4("192.168.1.5"));
	/* pointer loop: the name points to itself */
	m[22 + 4] = 0xc0;
	m[22 + 5] = 22 + 4;
	CHECK_EQ(nm_dns_parse(m, ml, &d), -1);
	/* forward pointer */
	ml = hex(m, sizeof(m), "0001 8180 0001 0000 0000 0000 c0 14 0001 0001 00 00 00 00 00 00");
	CHECK_EQ(nm_dns_parse(m, ml, &d), -1);
	/* counts that cannot fit */
	ml = hex(m, sizeof(m), "0001 8180 ffff ffff 0000 0000 00 0001 0001");
	CHECK_EQ(nm_dns_parse(m, ml, &d), -1);
	/* label longer than message */
	ml = hex(m, sizeof(m), "0001 0100 0001 0000 0000 0000 3f 61 61");
	CHECK_EQ(nm_dns_parse(m, ml, &d), -1);
}

static void t_mdns(void)
{
	size_t n = load(H_MDNS), l;
	const uint8_t *p = udp_payload(n, &l);
	static struct nm_mdns m;
	CHECK_EQ(nm_mdns_parse(p, l, &m), 0);
	CHECK(m.response);
	CHECK_EQ(m.nsvc, 1);
	CHECK_STR(m.svc[0].instance, "NAS WD");
	CHECK_STR(m.svc[0].type, "_smb._tcp");
	CHECK_STR(m.svc[0].domain, "local");
	CHECK_EQ(m.svc[0].port, 445);
	CHECK_STR(m.svc[0].target, "nas-wd.local");
	CHECK_STR(m.svc[0].txt, "path=/;u=guest");
	CHECK_EQ(m.nhost, 1);
	CHECK_STR(m.host[0].name, "nas-wd.local");
	CHECK_EQ(m.host[0].ip4, ip4("192.168.1.30"));
	TRUNCATION_SWEEP(p, l, CHECK_EQ(nm_mdns_parse(P, N, &m), -1));

	char a[64], b[64], c[64];
	CHECK_EQ(nm_sd_split("My.Printer._ipp._tcp.local", a, 64, b, 64, c, 64), 0);
	CHECK_STR(a, "My.Printer");
	CHECK_STR(b, "_ipp._tcp");
	CHECK_STR(c, "local");
	CHECK_EQ(nm_sd_split("_ipp._tcp.local", a, 64, b, 64, c, 64), 0);
	CHECK_STR(a, "");
	CHECK_EQ(nm_sd_split("host.local", a, 64, b, 64, c, 64), -1);
	CHECK_EQ(nm_sd_split("x._tcp.local", a, 64, b, 64, c, 64), -1);
}

static void t_llmnr(void)
{
	size_t n = load(H_LLMNR), l;
	const uint8_t *p = udp_payload(n, &l);
	struct nm_llmnr m;
	CHECK_EQ(nm_llmnr_parse(p, l, &m), 0);
	CHECK(m.response);
	CHECK_STR(m.qname, "WINPC");
	CHECK_EQ(m.nans, 1);
	CHECK_EQ(m.ans[0].ip4, ip4("192.168.1.40"));
	TRUNCATION_SWEEP(p, l, CHECK_EQ(nm_llmnr_parse(P, N, &m), -1));
}

static void t_nbns(void)
{
	size_t n = load(H_NBNS_REG), l;
	const uint8_t *p = udp_payload(n, &l);
	struct nm_nbns b;
	CHECK_EQ(nm_nbns_parse(p, l, &b), 0);
	CHECK_EQ(b.opcode, NBNS_OP_REGISTER);
	CHECK(!b.response);
	CHECK(b.has_q);
	CHECK_STR(b.q.name, "WINPC");
	CHECK_EQ(b.q.suffix, 0x20);
	CHECK(b.has_rr);
	CHECK_STR(b.rr.name, "WINPC");
	CHECK_EQ(b.naddr, 1);
	CHECK_EQ(b.addr[0], ip4("192.168.1.40"));
	TRUNCATION_SWEEP(p, l, CHECK_EQ(nm_nbns_parse(P, N, &b), -1));

	n = load(H_NBSTAT);
	p = udp_payload(n, &l);
	CHECK_EQ(nm_nbns_parse(p, l, &b), 0);
	CHECK(b.response);
	CHECK_EQ(b.rr_type, 0x21);
	CHECK_EQ(b.nnames, 2);
	CHECK_STR(b.names[0].name, "WINPC");
	CHECK_EQ(b.names[0].suffix, 0);
	CHECK_STR(b.names[1].name, "WORKGROUP");
	CHECK(b.names[1].flags & 0x8000);
	CHECK_EQ(b.unit_id[5], 0x77);
	TRUNCATION_SWEEP(p, l, (void)nm_nbns_parse(P, N, &b));

	uint8_t enc[32];
	memset(enc, 'A', 32);
	enc[0] = 'Z';
	struct nm_nb_name nn;
	CHECK_EQ(nm_nb_decode(enc, &nn), -1);
}

static void t_ssdp(void)
{
	size_t n = load(H_SSDP), l;
	const uint8_t *p = udp_payload(n, &l);
	struct nm_ssdp s;
	CHECK_EQ(nm_ssdp_parse(p, l, &s), 0);
	CHECK_EQ(s.kind, SSDP_NOTIFY);
	CHECK_STR(s.nt, "urn:schemas-upnp-org:device:InternetGatewayDevice:1");
	CHECK_STR(s.nts, "ssdp:alive");
	CHECK_STR(s.location, "http://192.168.1.1:49152/rootDesc.xml");
	CHECK_STR(s.server, "Linux/5.4 UPnP/1.1 MiniUPnPd/2.2");
	CHECK_EQ(s.max_age, 1800);
	TRUNCATION_SWEEP(p, l, (void)nm_ssdp_parse(P, N, &s));
	const char *ms = "M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\nMAN: \"ssdp:discover\"\r\n\r\n";
	CHECK_EQ(nm_ssdp_parse((const uint8_t *)ms, strlen(ms), &s), 0);
	CHECK_EQ(s.kind, SSDP_MSEARCH);
	CHECK_STR(s.st, "ssdp:all");
	const char *junk = "GET / HTTP/1.1\r\n\r\n";
	CHECK_EQ(nm_ssdp_parse((const uint8_t *)junk, strlen(junk), &s), -1);
}

static void t_rip(void)
{
	size_t n = load(H_RIP), l;
	const uint8_t *p = udp_payload(n, &l);
	struct nm_rip r;
	CHECK_EQ(nm_rip_parse(p, l, &r), 0);
	CHECK_EQ(r.cmd, 2);
	CHECK_EQ(r.version, 2);
	CHECK_EQ(r.nrte, 2);
	CHECK_EQ(r.rte[0].addr, ip4("172.16.5.0"));
	CHECK_EQ(r.rte[0].mask, ip4("255.255.255.0"));
	CHECK_EQ(r.rte[0].metric, 2);
	CHECK_EQ(r.rte[1].metric, 3);
	TRUNCATION_SWEEP(p, l, (void)nm_rip_parse(P, N, &r));
	CHECK_EQ(nm_rip_parse(p, l - 1, &r), -1);
}

T_SUITE(suite_dissect_l2) = {
	T(t_eth_arp), T(t_eth_vlan), T(t_dot1q), T(t_stp), T(t_lldp), T(t_cdp), T_END,
};
T_SUITE(suite_dissect_l3) = {
	T(t_ip4_udp), T(t_tcp), T(t_ip6_ndp), T(t_ospf), T(t_vrrp), T_END,
};
T_SUITE(suite_dissect_app) = {
	T(t_dhcp), T(t_dns), T(t_mdns), T(t_llmnr), T(t_nbns), T(t_ssdp), T(t_rip), T_END,
};
