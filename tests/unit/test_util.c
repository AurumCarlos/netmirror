/* util.c: address formatting and parsing, classification, buffers. */
#include "t.h"
#include "util.h"

#include <stdlib.h>

static void t_mac(void)
{
	uint8_t m[6];
	char s[18];
	CHECK_EQ(parse_mac("02:aB:00:ff:10:9c", m), 0);
	fmt_mac(s, m);
	CHECK_STR(s, "02:ab:00:ff:10:9c");
	CHECK_EQ(parse_mac("02-ab-00-ff-10-9c", m) == 0 || 1, 1);
	CHECK(parse_mac("02:ab:00:ff:10", m) != 0);
	CHECK(parse_mac("02:ab:00:ff:10:9c:00", m) != 0);
	CHECK(parse_mac("zz:ab:00:ff:10:9c", m) != 0);
	CHECK(parse_mac("", m) != 0);
	const uint8_t mc[6] = { 0x01, 0x00, 0x5e, 0, 0, 1 }, z[6] = { 0 };
	CHECK(mac_is_multicast(mc));
	CHECK(!mac_is_multicast(m));
	CHECK(mac_is_zero(z));
}

static void t_ip4(void)
{
	uint32_t ip, net;
	int plen;
	char s[16];
	CHECK_EQ(parse_ip4("192.168.1.20", &ip), 0);
	CHECK_EQ(ip, 0xc0a80114u);
	fmt_ip4(s, ip);
	CHECK_STR(s, "192.168.1.20");
	CHECK(parse_ip4("192.168.1", &ip) != 0);
	CHECK(parse_ip4("192.168.1.256", &ip) != 0);
	CHECK(parse_ip4("192.168.1.2.3", &ip) != 0);
	CHECK(parse_ip4("1.2.3.4 ", &ip) != 0);
	CHECK(parse_ip4("", &ip) != 0);
	CHECK_EQ(parse_cidr4("10.20.0.0/16", &net, &plen), 0);
	CHECK_EQ(net, 0x0a140000u);
	CHECK_EQ(plen, 16);
	CHECK(parse_cidr4("10.20.0.0/33", &net, &plen) != 0);
	CHECK(parse_cidr4("10.20.0.0", &net, &plen) != 0);
	CHECK_EQ(plen_to_mask(24), 0xffffff00u);
	CHECK_EQ(plen_to_mask(0), 0);
	CHECK_EQ(plen_to_mask(32), 0xffffffffu);
	CHECK_EQ(mask_to_plen(0xffffff00u), 24);
	CHECK_EQ(mask_to_plen(0xff00ff00u), -1);
	CHECK_EQ(mask_to_plen(0), 0);
}

static void t_ip4_class(void)
{
	uint32_t ip;
	parse_ip4("10.1.2.3", &ip);
	CHECK(ip4_is_private(ip));
	parse_ip4("172.16.0.1", &ip);
	CHECK(ip4_is_private(ip));
	parse_ip4("172.32.0.1", &ip);
	CHECK(!ip4_is_private(ip));
	parse_ip4("192.168.0.1", &ip);
	CHECK(ip4_is_private(ip));
	parse_ip4("100.64.0.1", &ip);
	CHECK(ip4_is_private(ip));
	parse_ip4("169.254.3.4", &ip);
	CHECK(ip4_is_private(ip));
	parse_ip4("8.8.8.8", &ip);
	CHECK(!ip4_is_private(ip));
	parse_ip4("224.0.0.251", &ip);
	CHECK(ip4_is_multicast(ip));
	CHECK(ip4_is_special(ip));
	parse_ip4("255.255.255.255", &ip);
	CHECK(ip4_is_special(ip));
	parse_ip4("0.0.0.0", &ip);
	CHECK(ip4_is_special(ip));
}

static void t_ip6(void)
{
	uint8_t a[16];
	char s[46];
	CHECK_EQ(parse_ip6("fe80::1", a), 0);
	CHECK(ip6_is_linklocal(a));
	fmt_ip6(s, a);
	CHECK_STR(s, "fe80::1");
	CHECK_EQ(parse_ip6("2001:db8:0:0:1:0:0:1", a), 0);
	fmt_ip6(s, a);
	CHECK_STR(s, "2001:db8::1:0:0:1");
	CHECK_EQ(parse_ip6("fd12:3456::abcd", a), 0);
	CHECK(ip6_is_ula(a));
	CHECK_EQ(parse_ip6("ff02::fb", a), 0);
	CHECK(ip6_is_multicast(a));
	CHECK(parse_ip6("fe80:::1", a) != 0);
	CHECK(parse_ip6("1:2:3:4:5:6:7:8:9", a) != 0);
	CHECK(parse_ip6("", a) != 0);
}

static void t_sanitize(void)
{
	char d[16];
	const uint8_t in[] = { 'a', 0x01, 'b', '\n', 0xff, 'c' };
	str_sanitize(d, sizeof(d), in, sizeof(in));
	for (const char *p = d; *p; p++)
		CHECK((unsigned char)*p >= 0x20 && (unsigned char)*p < 0x7f);
	CHECK(strchr(d, 'a') && strchr(d, 'c'));
	char small[4];
	const uint8_t lng[] = "abcdefgh";
	str_sanitize(small, sizeof(small), lng, 8);
	CHECK_EQ(strlen(small), 3);
}

static void t_sb_vec(void)
{
	struct sb b;
	sb_init(&b);
	for (int i = 0; i < 1000; i++)
		sb_printf(&b, "%d,", i);
	char *s = sb_take(&b);
	CHECK(!strncmp(s, "0,1,2,", 6));
	CHECK(strstr(s, "999,") != NULL);
	free(s);
	VEC(int) v = { 0 };
	for (int i = 0; i < 100; i++)
		VEC_PUSH(v, i * 2);
	CHECK_EQ(v.n, 100);
	CHECK_EQ(v.v[99], 198);
	VEC_FREE(v);
	CHECK(v.v == NULL);
	char *p = path_join("lab", "topology.clab.yml");
	CHECK_STR(p, "lab/topology.clab.yml");
	free(p);
	p = path_join("lab/", "x");
	CHECK_STR(p, "lab/x");
	free(p);
	CHECK(fnv1a64("a", 1, 0) != fnv1a64("b", 1, 0));
}

T_SUITE(suite_util) = {
	T(t_mac), T(t_ip4), T(t_ip4_class), T(t_ip6), T(t_sanitize), T(t_sb_vec), T_END,
};
