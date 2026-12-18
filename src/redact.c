/* --redact: replaces MAC addresses, free-text names and public IP addresses
 * with stable pseudonyms, everywhere in the model (identifiers and evidence
 * details included).
 *
 * Pseudonyms are derived with SipHash-2-4 keyed by the model's random
 * redaction_salt, so the same input always maps to the same pseudonym for a
 * given model (show and export agree) while different models are unlinkable.
 * The salt itself is removed from redacted output. */
#include "redact.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* ---- SipHash-2-4 (Aumasson & Bernstein, public domain reference) ---- */

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND                                                              \
	do {                                                                  \
		v0 += v1;                                                     \
		v1 = ROTL(v1, 13);                                            \
		v1 ^= v0;                                                     \
		v0 = ROTL(v0, 32);                                            \
		v2 += v3;                                                     \
		v3 = ROTL(v3, 16);                                            \
		v3 ^= v2;                                                     \
		v0 += v3;                                                     \
		v3 = ROTL(v3, 21);                                            \
		v3 ^= v0;                                                     \
		v2 += v1;                                                     \
		v1 = ROTL(v1, 17);                                            \
		v1 ^= v2;                                                     \
		v2 = ROTL(v2, 32);                                            \
	} while (0)

static uint64_t le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (int i = 7; i >= 0; i--)
		v = v << 8 | p[i];
	return v;
}

uint64_t nm_siphash(const uint8_t key[16], const void *data, size_t len)
{
	const uint8_t *in = data;
	uint64_t k0 = le64(key), k1 = le64(key + 8);
	uint64_t v0 = 0x736f6d6570736575ull ^ k0, v1 = 0x646f72616e646f6dull ^ k1;
	uint64_t v2 = 0x6c7967656e657261ull ^ k0, v3 = 0x7465646279746573ull ^ k1;
	uint64_t b = (uint64_t)len << 56;
	size_t i;
	for (i = 0; i + 8 <= len; i += 8) {
		uint64_t m = le64(in + i);
		v3 ^= m;
		SIPROUND;
		SIPROUND;
		v0 ^= m;
	}
	for (size_t k = 0; i + k < len; k++)
		b |= (uint64_t)in[i + k] << (8 * k);
	v3 ^= b;
	SIPROUND;
	SIPROUND;
	v0 ^= b;
	v2 ^= 0xff;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	SIPROUND;
	return v0 ^ v1 ^ v2 ^ v3;
}

/* ------------------------------------------------------------------- */

struct rctx {
	uint8_t key[16];
	VEC(char *) names;   /* sensitive names, longest first after sort */
	VEC(uint32_t) pub_in, pub_out;
	int nfile;
};

static uint64_t h64(const struct rctx *r, const char *tag, const void *p, size_t n)
{
	uint8_t buf[512];
	size_t tl = strlen(tag);
	if (tl + n > sizeof(buf))
		n = sizeof(buf) - tl;
	memcpy(buf, tag, tl);
	memcpy(buf + tl, p, n);
	return nm_siphash(r->key, buf, tl + n);
}

static const char *const generic_names[] = {
	"local", "lan", "home", "localdomain", "home.arpa", "workgroup", "localhost", "router",
	"gateway", "switch", "_gateway", "wpad",
};

static int is_generic(const char *s)
{
	for (size_t i = 0; i < ARRAY_LEN(generic_names); i++)
		if (!strcasecmp(s, generic_names[i]))
			return 1;
	return 0;
}

static void add_name(struct rctx *r, const char *s)
{
	if (!s || strlen(s) < 2 || is_generic(s))
		return;
	for (size_t i = 0; i < r->names.n; i++)
		if (!strcasecmp(r->names.v[i], s))
			return;
	VEC_PUSH(r->names, xstrdup(s));
	/* also register the parts of dotted names */
	const char *dot = strchr(s, '.');
	if (dot && dot != s) {
		char *first = xstrndup(s, (size_t)(dot - s));
		add_name(r, first);
		free(first);
		add_name(r, dot + 1);
	}
}

static void collect_names(struct rctx *r, const struct json *j, const char *ctx)
{
	if (!j)
		return;
	if (j->t == J_ARR) {
		for (size_t i = 0; i < j->len; i++)
			collect_names(r, j->u.items[i], ctx);
		return;
	}
	if (j->t != J_OBJ)
		return;
	const char *type = json_get_str(j, "type");
	for (size_t i = 0; i < j->len; i++) {
		const char *k = j->u.members[i].key;
		const struct json *v = j->u.members[i].val;
		int sensitive = 0;
		if (v->t == J_STR) {
			if (!strcmp(ctx, "names") && (!strcmp(k, "name") || !strcmp(k, "fqdn")))
				sensitive = 1;
			if (type && !strcmp(type, "switch") &&
			    (!strcmp(k, "name") || !strcmp(k, "description") || !strcmp(k, "platform")))
				sensitive = 1;
			if (!strcmp(ctx, "services") && (!strcmp(k, "instance") || !strcmp(k, "info")))
				sensitive = 1;
			if (!strcmp(k, "domain"))
				sensitive = 1;
			if (sensitive)
				add_name(r, v->s);
		}
		collect_names(r, v, k);
	}
}

static int cmp_len_desc(const void *a, const void *b)
{
	size_t la = strlen(*(char *const *)a), lb = strlen(*(char *const *)b);
	return la < lb ? 1 : la > lb ? -1 : strcmp(*(char *const *)a, *(char *const *)b);
}

static int ishex(int c)
{
	return isxdigit(c);
}

static void map_mac(struct rctx *r, const uint8_t in[6], uint8_t out[6])
{
	if ((in[0] & 1) || (in[0] == 0 && in[1] == 0 && in[2] == 0x5e) || mac_is_zero(in)) {
		memcpy(out, in, 6);
		return;
	}
	uint64_t h = h64(r, "mac", in, 6);
	out[0] = 0x02;
	for (int i = 1; i < 6; i++)
		out[i] = (uint8_t)(h >> (8 * i));
}

static int ip_redact_needed(uint32_t ip)
{
	return !ip4_is_private(ip) && !ip4_is_special(ip) && (ip >> 28) != 0xe &&
	       ip != 0;
}

static uint32_t map_ip4(struct rctx *r, uint32_t ip)
{
	for (size_t i = 0; i < r->pub_in.n; i++)
		if (r->pub_in.v[i] == ip)
			return r->pub_out.v[i];
	/* 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24: 768 addresses */
	static const uint32_t bases[3] = { 0xc0000200u, 0xc6336400u, 0xcb007100u };
	uint8_t b[4] = { (uint8_t)(ip >> 24), (uint8_t)(ip >> 16), (uint8_t)(ip >> 8), (uint8_t)ip };
	uint64_t h = h64(r, "ip4", b, 4);
	uint32_t slot = (uint32_t)(h % 762); /* avoid .0 and .255 */
	uint32_t out = 0;
	for (uint32_t tries = 0; tries < 768; tries++) {
		uint32_t s = (slot + tries) % 762;
		out = bases[s / 254] + 1 + s % 254;
		int used = 0;
		for (size_t i = 0; i < r->pub_out.n; i++)
			if (r->pub_out.v[i] == out)
				used = 1;
		if (!used)
			break;
	}
	VEC_PUSH(r->pub_in, ip);
	VEC_PUSH(r->pub_out, out);
	return out;
}

static void map_ip6(struct rctx *r, const uint8_t in[16], uint8_t out[16])
{
	static const uint8_t loop[16] = { [15] = 1 }, zero[16];
	if (ip6_is_multicast(in) || !memcmp(in, loop, 16) || !memcmp(in, zero, 16)) {
		memcpy(out, in, 16);
		return;
	}
	uint64_t hi = h64(r, "ip6p", in, 8);
	uint64_t lo = h64(r, "ip6i", in + 8, 8);
	static const uint8_t z8[8];
	if (ip6_is_linklocal(in)) {
		memcpy(out, in, 8);
	} else {
		out[0] = 0x20;
		out[1] = 0x01;
		out[2] = 0x0d;
		out[3] = 0xb8;
		for (int i = 4; i < 8; i++)
			out[i] = (uint8_t)(hi >> (8 * i));
	}
	if (!memcmp(in + 8, z8, 8))
		memset(out + 8, 0, 8);
	else
		for (int i = 8; i < 16; i++)
			out[i] = (uint8_t)(lo >> (8 * (i - 8)));
}

static int is_word(int c)
{
	return isalnum(c) || c == '-' || c == '_';
}

/* True when s[i] follows an identifier prefix such as "host:" or "host:ip:":
 * a run of letters, not all of them hex digits, then a colon. */
static int after_prefix(const char *s, size_t i)
{
	if (i < 2 || s[i - 1] != ':')
		return 0;
	size_t k = i - 1;
	int nonhex = 0;
	while (k > 0 && isalpha((unsigned char)s[k - 1])) {
		if (!isxdigit((unsigned char)s[k - 1]))
			nonhex = 1;
		k--;
	}
	return nonhex && k < i - 1;
}

/* Rewrites one string. */
static char *redact_str(struct rctx *r, const char *s)
{
	struct sb b;
	sb_init(&b);
	size_t n = strlen(s);
	for (size_t i = 0; i < n;) {
		int prev = i ? (unsigned char)s[i - 1] : 0;
		/* MAC aa:bb:cc:dd:ee:ff */
		if (i + 17 <= n && (!(prev && (ishex(prev) || prev == ':')) || after_prefix(s, i))) {
			int ok = 1;
			for (int k = 0; k < 17 && ok; k++) {
				char ch = s[i + k];
				ok = (k % 3 == 2) ? ch == ':' : ishex((unsigned char)ch);
			}
			if (ok && i + 17 < n && (ishex((unsigned char)s[i + 17]) || s[i + 17] == ':'))
				ok = 0;
			if (ok) {
				char tmp[18];
				memcpy(tmp, s + i, 17);
				tmp[17] = 0;
				uint8_t mac[6], out[6];
				if (parse_mac(tmp, mac) == 0) {
					map_mac(r, mac, out);
					fmt_mac(tmp, out);
					sb_puts(&b, tmp);
					i += 17;
					continue;
				}
			}
		}
		/* IPv4 / IPv6 tokens */
		if ((isxdigit((unsigned char)s[i]) || s[i] == ':') &&
		    (!(prev && (isxdigit(prev) || prev == ':' || prev == '.' || isalpha(prev))) ||
		     (after_prefix(s, i) && s[i] != ':'))) {
			size_t j = i;
			int colons = 0, dots = 0;
			while (j < n && (isxdigit((unsigned char)s[j]) || s[j] == ':' || s[j] == '.')) {
				colons += s[j] == ':';
				dots += s[j] == '.';
				j++;
			}
			/* do not eat a word: "dead:beef" in "deadbeefcafe" etc. */
			if (j < n && (isalpha((unsigned char)s[j]) || s[j] == '_' || s[j] == '-'))
				goto plain;
			size_t end = j;
			while (end > i && (s[end - 1] == '.' || (s[end - 1] == ':' && !(end >= i + 2 && s[end - 2] == ':'))))
				end--;
			char tok[64];
			if (end - i < sizeof(tok) && end > i) {
				memcpy(tok, s + i, end - i);
				tok[end - i] = 0;
				struct in_addr a4;
				uint8_t a6[16], o6[16];
				if (colons == 0 && dots == 3 && inet_pton(AF_INET, tok, &a4) == 1) {
					uint32_t ip = ntohl(a4.s_addr);
					if (ip_redact_needed(ip))
						ip = map_ip4(r, ip);
					char o[16];
					fmt_ip4(o, ip);
					sb_puts(&b, o);
					i = end;
					continue;
				}
				if (colons >= 2 && inet_pton(AF_INET6, tok, a6) == 1) {
					char o[46];
					map_ip6(r, a6, o6);
					fmt_ip6(o, o6);
					sb_puts(&b, o);
					i = end;
					continue;
				}
			}
		}
plain:
		/* sensitive names on word boundaries, case-insensitive */
		if (!is_word(prev) || !prev) {
			int done = 0;
			for (size_t k = 0; k < r->names.n && !done; k++) {
				const char *nm = r->names.v[k];
				size_t l = strlen(nm);
				if (l > n - i || strncasecmp(s + i, nm, l))
					continue;
				if (i + l < n && is_word((unsigned char)s[i + l]))
					continue;
				char low[256];
				size_t q;
				for (q = 0; q < l && q + 1 < sizeof(low); q++)
					low[q] = (char)tolower((unsigned char)nm[q]);
				low[q] = 0;
				uint64_t h = h64(r, "name", low, q);
				sb_printf(&b, "%s-%04x", strchr(nm, '.') ? "domain" : "name", (unsigned)(h & 0xffff));
				i += l;
				done = 1;
			}
			if (done)
				continue;
		}
		sb_putc(&b, s[i]);
		i++;
	}
	return sb_take(&b);
}

static void walk(struct rctx *r, struct json *j, const char *key)
{
	if (!j)
		return;
	if (j->t == J_STR) {
		char *n = redact_str(r, j->s);
		free(j->s);
		j->s = n;
		j->len = strlen(n);
		return;
	}
	if (j->t == J_ARR) {
		for (size_t i = 0; i < j->len; i++) {
			if (key && !strcmp(key, "files") && j->u.items[i]->t == J_STR) {
				free(j->u.items[i]->s);
				j->u.items[i]->s = xasprintf("capture-%d", ++r->nfile);
				j->u.items[i]->len = strlen(j->u.items[i]->s);
				continue;
			}
			walk(r, j->u.items[i], key);
		}
		return;
	}
	if (j->t == J_OBJ) {
		for (size_t i = 0; i < j->len; i++) {
			struct json_member *m = &j->u.members[i];
			/* object keys never hold data in this schema */
			walk(r, m->val, m->key);
		}
	}
}

static int hexkey(const char *s, uint8_t key[16])
{
	if (!s || strlen(s) != 32)
		return -1;
	for (int i = 0; i < 16; i++) {
		int hi = isdigit((unsigned char)s[2 * i]) ? s[2 * i] - '0' : tolower((unsigned char)s[2 * i]) - 'a' + 10;
		int lo = isdigit((unsigned char)s[2 * i + 1]) ? s[2 * i + 1] - '0'
							      : tolower((unsigned char)s[2 * i + 1]) - 'a' + 10;
		if (hi < 0 || hi > 15 || lo < 0 || lo > 15)
			return -1;
		key[i] = (uint8_t)(hi << 4 | lo);
	}
	return 0;
}

int nm_redact(struct json *model)
{
	struct rctx r;
	memset(&r, 0, sizeof(r));
	if (hexkey(json_get_str(model, "redaction_salt"), r.key) != 0) {
		nm_err("model has no valid redaction_salt; regenerate it with a current `netmirror infer`");
		return -1;
	}
	collect_names(&r, model, "");
	nm_qsort(r.names.v, r.names.n, sizeof(char *), cmp_len_desc);
	json_remove(model, "redaction_salt");
	walk(&r, model, NULL);
	json_set(model, "redacted", json_bool(1));
	for (size_t i = 0; i < r.names.n; i++)
		free(r.names.v[i]);
	VEC_FREE(r.names);
	VEC_FREE(r.pub_in);
	VEC_FREE(r.pub_out);
	return 0;
}
