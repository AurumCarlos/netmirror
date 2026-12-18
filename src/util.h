#ifndef NM_UTIL_H
#define NM_UTIL_H

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NM_VERSION "0.1.0"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

/* Error reporting: prefix with "netmirror: ". */
void nm_err(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void nm_warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
/* Like nm_err, appends ": strerror(errno)". */
void nm_perr(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
_Noreturn void nm_die(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Allocation helpers abort with a message on failure (out of memory is not
 * recoverable for a CLI tool). */
void *xmalloc(size_t n);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t n);
void *xreallocarray(void *p, size_t n, size_t sz);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
char *xasprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* qsort that accepts an empty (possibly NULL) array */
static inline void nm_qsort(void *base, size_t n, size_t sz, int (*cmp)(const void *, const void *))
{
	if (n > 1)
		qsort(base, n, sz, cmp);
}

/* Growable array: struct { T *v; size_t n, cap; } */
#define VEC(T) struct { T *v; size_t n, cap; }
#define VEC_PUSH(vec, val)                                                    \
	do {                                                                  \
		if ((vec).n == (vec).cap) {                                   \
			(vec).cap = (vec).cap ? (vec).cap * 2 : 8;            \
			(vec).v = xreallocarray((vec).v, (vec).cap,           \
						sizeof(*(vec).v));            \
		}                                                             \
		(vec).v[(vec).n++] = (val);                                   \
	} while (0)
#define VEC_PUSH_ZERO(vec)                                                    \
	do {                                                                  \
		if ((vec).n == (vec).cap) {                                   \
			(vec).cap = (vec).cap ? (vec).cap * 2 : 8;            \
			(vec).v = xreallocarray((vec).v, (vec).cap,           \
						sizeof(*(vec).v));            \
		}                                                             \
		memset(&(vec).v[(vec).n], 0, sizeof(*(vec).v));               \
		(vec).n++;                                                    \
	} while (0)
#define VEC_FREE(vec)                                                         \
	do {                                                                  \
		free((vec).v);                                                \
		(vec).v = NULL;                                               \
		(vec).n = (vec).cap = 0;                                      \
	} while (0)

/* String builder. */
struct sb {
	char *s;
	size_t len, cap;
};
void sb_init(struct sb *b);
void sb_free(struct sb *b);
void sb_putc(struct sb *b, char c);
void sb_puts(struct sb *b, const char *s);
void sb_putn(struct sb *b, const char *s, size_t n);
void sb_printf(struct sb *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sb_vprintf(struct sb *b, const char *fmt, va_list ap) __attribute__((format(printf, 2, 0)));
/* Returns the string (never NULL) and leaves the builder empty. */
char *sb_take(struct sb *b);
static inline const char *sb_str(const struct sb *b) { return b->s ? b->s : ""; }

/* Address helpers. */
void fmt_mac(char out[18], const uint8_t mac[6]);
int parse_mac(const char *s, uint8_t mac[6]);
void fmt_ip4(char out[16], uint32_t ip); /* host byte order */
int parse_ip4(const char *s, uint32_t *ip);
void fmt_ip6(char out[46], const uint8_t ip[16]);
int parse_ip6(const char *s, uint8_t ip[16]);
int parse_cidr4(const char *s, uint32_t *net, int *plen);
uint32_t plen_to_mask(int plen);
int mask_to_plen(uint32_t mask); /* -1 if not contiguous */

int ip4_is_private(uint32_t ip);   /* RFC 1918, CGNAT, link-local, loopback */
int ip4_is_multicast(uint32_t ip);
int ip4_is_special(uint32_t ip);   /* 0/8, broadcast, multicast, loopback */
int ip6_is_linklocal(const uint8_t ip[16]);
int ip6_is_ula(const uint8_t ip[16]);
int ip6_is_multicast(const uint8_t ip[16]);
int mac_is_multicast(const uint8_t mac[6]);
int mac_is_zero(const uint8_t mac[6]);

/* Copies a byte string into dst as printable ASCII (others -> '?'),
 * always NUL terminated. */
void str_sanitize(char *dst, size_t dstsz, const uint8_t *src, size_t n);

/* File helpers. */
char *read_file(const char *path, size_t *len); /* NULL + nm_perr on error */
int write_file(const char *path, const char *data, size_t len, int mode);
int mkdir_p(const char *path, int mode);
char *path_join(const char *a, const char *b);

/* Hash (FNV-1a 64) */
uint64_t fnv1a64(const void *p, size_t n, uint64_t seed);

#endif
