#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void vmsg(const char *kind, const char *fmt, va_list ap, int with_errno)
	__attribute__((format(printf, 2, 0)));

static void vmsg(const char *kind, const char *fmt, va_list ap, int with_errno)
{
	int e = errno;
	fprintf(stderr, "netmirror: %s", kind);
	vfprintf(stderr, fmt, ap);
	if (with_errno)
		fprintf(stderr, ": %s", strerror(e));
	fputc('\n', stderr);
}

void nm_err(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vmsg("error: ", fmt, ap, 0);
	va_end(ap);
}

void nm_warn(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vmsg("warning: ", fmt, ap, 0);
	va_end(ap);
}

void nm_perr(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vmsg("error: ", fmt, ap, 1);
	va_end(ap);
}

void nm_die(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vmsg("fatal: ", fmt, ap, 0);
	va_end(ap);
	exit(2);
}

void *xmalloc(size_t n)
{
	void *p = malloc(n ? n : 1);
	if (!p)
		nm_die("out of memory");
	return p;
}

void *xcalloc(size_t n, size_t sz)
{
	void *p = calloc(n ? n : 1, sz ? sz : 1);
	if (!p)
		nm_die("out of memory");
	return p;
}

void *xrealloc(void *p, size_t n)
{
	void *q = realloc(p, n ? n : 1);
	if (!q)
		nm_die("out of memory");
	return q;
}

void *xreallocarray(void *p, size_t n, size_t sz)
{
	if (sz && n > SIZE_MAX / sz)
		nm_die("allocation overflow");
	return xrealloc(p, n * sz);
}

char *xstrdup(const char *s)
{
	return xstrndup(s, strlen(s));
}

char *xstrndup(const char *s, size_t n)
{
	size_t l = strnlen(s, n);
	char *d = xmalloc(l + 1);
	memcpy(d, s, l);
	d[l] = 0;
	return d;
}

char *xasprintf(const char *fmt, ...)
{
	struct sb b;
	va_list ap;
	sb_init(&b);
	va_start(ap, fmt);
	sb_vprintf(&b, fmt, ap);
	va_end(ap);
	return sb_take(&b);
}

void sb_init(struct sb *b)
{
	b->s = NULL;
	b->len = b->cap = 0;
}

void sb_free(struct sb *b)
{
	free(b->s);
	sb_init(b);
}

static void sb_grow(struct sb *b, size_t extra)
{
	if (extra > SIZE_MAX - b->len - 1)
		nm_die("string too long");
	size_t need = b->len + extra + 1;
	if (need <= b->cap)
		return;
	size_t cap = b->cap ? b->cap : 64;
	while (cap < need)
		cap = cap > SIZE_MAX / 2 ? need : cap * 2;
	b->s = xrealloc(b->s, cap);
	b->cap = cap;
}

void sb_putn(struct sb *b, const char *s, size_t n)
{
	sb_grow(b, n);
	if (n)
		memcpy(b->s + b->len, s, n);
	b->len += n;
	b->s[b->len] = 0;
}

void sb_putc(struct sb *b, char c)
{
	sb_putn(b, &c, 1);
}

void sb_puts(struct sb *b, const char *s)
{
	sb_putn(b, s, strlen(s));
}

void sb_vprintf(struct sb *b, const char *fmt, va_list ap)
{
	va_list ap2;
	va_copy(ap2, ap);
	int n = vsnprintf(NULL, 0, fmt, ap2);
	va_end(ap2);
	if (n < 0)
		nm_die("formatting error");
	sb_grow(b, (size_t)n);
	vsnprintf(b->s + b->len, (size_t)n + 1, fmt, ap);
	b->len += (size_t)n;
}

void sb_printf(struct sb *b, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	sb_vprintf(b, fmt, ap);
	va_end(ap);
}

char *sb_take(struct sb *b)
{
	char *s = b->s ? b->s : xstrdup("");
	sb_init(b);
	return s;
}

void fmt_mac(char out[18], const uint8_t m[6])
{
	snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3],
		 m[4], m[5]);
}

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c = tolower(c);
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

int parse_mac(const char *s, uint8_t mac[6])
{
	for (int i = 0; i < 6; i++) {
		int h = hexval((unsigned char)s[0]);
		int l = h < 0 ? -1 : hexval((unsigned char)s[1]);
		if (h < 0 || l < 0)
			return -1;
		mac[i] = (uint8_t)(h << 4 | l);
		s += 2;
		if (i < 5) {
			if (*s != ':' && *s != '-')
				return -1;
			s++;
		}
	}
	return *s ? -1 : 0;
}

void fmt_ip4(char out[16], uint32_t ip)
{
	snprintf(out, 16, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255,
		 (ip >> 8) & 255, ip & 255);
}

int parse_ip4(const char *s, uint32_t *ip)
{
	struct in_addr a;
	if (inet_pton(AF_INET, s, &a) != 1)
		return -1;
	*ip = ntohl(a.s_addr);
	return 0;
}

void fmt_ip6(char out[46], const uint8_t ip[16])
{
	if (!inet_ntop(AF_INET6, ip, out, 46))
		snprintf(out, 46, "?");
}

int parse_ip6(const char *s, uint8_t ip[16])
{
	return inet_pton(AF_INET6, s, ip) == 1 ? 0 : -1;
}

uint32_t plen_to_mask(int plen)
{
	if (plen <= 0)
		return 0;
	if (plen >= 32)
		return 0xffffffffu;
	return 0xffffffffu << (32 - plen);
}

int mask_to_plen(uint32_t mask)
{
	int n = 0;
	while (n < 32 && (mask & (0x80000000u >> n)))
		n++;
	return plen_to_mask(n) == mask ? n : -1;
}

int parse_cidr4(const char *s, uint32_t *net, int *plen)
{
	char buf[32];
	const char *slash = strchr(s, '/');
	if (!slash || (size_t)(slash - s) >= sizeof(buf))
		return -1;
	memcpy(buf, s, (size_t)(slash - s));
	buf[slash - s] = 0;
	char *end;
	errno = 0;
	long p = strtol(slash + 1, &end, 10);
	if (errno || *end || p < 0 || p > 32 || end == slash + 1)
		return -1;
	if (parse_ip4(buf, net))
		return -1;
	*plen = (int)p;
	*net &= plen_to_mask(*plen);
	return 0;
}

int ip4_is_private(uint32_t ip)
{
	return (ip >> 24) == 10 || (ip >> 20) == (172u << 4 | 1) ||
	       (ip >> 16) == (192u << 8 | 168) || (ip >> 22) == (100u << 2 | 1) ||
	       (ip >> 16) == (169u << 8 | 254) || (ip >> 24) == 127;
}

int ip4_is_multicast(uint32_t ip)
{
	return (ip >> 28) == 0xe;
}

int ip4_is_special(uint32_t ip)
{
	return (ip >> 24) == 0 || ip == 0xffffffffu || ip4_is_multicast(ip) ||
	       (ip >> 24) == 127 || (ip >> 28) == 0xf;
}

int ip6_is_linklocal(const uint8_t ip[16])
{
	return ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80;
}

int ip6_is_ula(const uint8_t ip[16])
{
	return (ip[0] & 0xfe) == 0xfc;
}

int ip6_is_multicast(const uint8_t ip[16])
{
	return ip[0] == 0xff;
}

int mac_is_multicast(const uint8_t mac[6])
{
	return mac[0] & 1;
}

int mac_is_zero(const uint8_t mac[6])
{
	static const uint8_t z[6];
	return memcmp(mac, z, 6) == 0;
}

void str_sanitize(char *dst, size_t dstsz, const uint8_t *src, size_t n)
{
	size_t j = 0;
	if (!dstsz)
		return;
	for (size_t i = 0; i < n && j + 1 < dstsz; i++) {
		uint8_t c = src[i];
		if (c == 0)
			break;
		dst[j++] = (c >= 0x20 && c < 0x7f) ? (char)c : '?';
	}
	dst[j] = 0;
}

char *read_file(const char *path, size_t *len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		nm_perr("cannot open %s", path);
		return NULL;
	}
	struct sb b;
	sb_init(&b);
	char buf[65536];
	for (;;) {
		ssize_t n = read(fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			nm_perr("cannot read %s", path);
			sb_free(&b);
			close(fd);
			return NULL;
		}
		if (n == 0)
			break;
		sb_putn(&b, buf, (size_t)n);
	}
	if (close(fd) != 0) {
		nm_perr("cannot close %s", path);
		sb_free(&b);
		return NULL;
	}
	if (len)
		*len = b.len;
	return sb_take(&b);
}

int write_file(const char *path, const char *data, size_t len, int mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
	if (fd < 0) {
		nm_perr("cannot create %s", path);
		return -1;
	}
	size_t off = 0;
	while (off < len) {
		ssize_t n = write(fd, data + off, len - off);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			nm_perr("cannot write %s", path);
			close(fd);
			return -1;
		}
		off += (size_t)n;
	}
	if (fchmod(fd, (mode_t)mode) != 0) {
		nm_perr("cannot chmod %s", path);
		close(fd);
		return -1;
	}
	if (close(fd) != 0) {
		nm_perr("cannot close %s", path);
		return -1;
	}
	return 0;
}

int mkdir_p(const char *path, int mode)
{
	char *tmp = xstrdup(path);
	size_t l = strlen(tmp);
	while (l > 1 && tmp[l - 1] == '/')
		tmp[--l] = 0;
	for (char *p = tmp + 1; ; p++) {
		int last = *p == 0;
		if (*p == '/' || last) {
			char c = *p;
			*p = 0;
			if (mkdir(tmp, (mode_t)mode) != 0 && errno != EEXIST) {
				nm_perr("cannot create directory %s", tmp);
				free(tmp);
				return -1;
			}
			*p = c;
		}
		if (last)
			break;
	}
	struct stat st;
	if (stat(tmp, &st) != 0 || !S_ISDIR(st.st_mode)) {
		nm_err("%s is not a directory", tmp);
		free(tmp);
		return -1;
	}
	free(tmp);
	return 0;
}

char *path_join(const char *a, const char *b)
{
	size_t la = strlen(a);
	if (la && a[la - 1] == '/')
		return xasprintf("%s%s", a, b);
	return xasprintf("%s/%s", a, b);
}

uint64_t fnv1a64(const void *p, size_t n, uint64_t seed)
{
	const uint8_t *s = p;
	uint64_t h = 0xcbf29ce484222325ull ^ seed;
	for (size_t i = 0; i < n; i++) {
		h ^= s[i];
		h *= 0x100000001b3ull;
	}
	return h;
}
