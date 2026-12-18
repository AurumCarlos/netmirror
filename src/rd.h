/* Bounds-checked big-endian reader used by every dissector.
 *
 * Every accessor checks the remaining length first. On underflow it sets a
 * sticky error flag, returns 0 and never touches memory outside [p, p+len).
 * Callers check rd_ok() once after a group of reads. */
#ifndef NM_RD_H
#define NM_RD_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct rd {
	const uint8_t *p;
	size_t len;
	size_t off;
	int err;
};

static inline struct rd rd_init(const uint8_t *p, size_t len)
{
	struct rd r = { p, p ? len : 0, 0, 0 };
	return r;
}

static inline size_t rd_left(const struct rd *r)
{
	return r->err ? 0 : r->len - r->off;
}

static inline int rd_ok(const struct rd *r)
{
	return !r->err;
}

static inline int rd_need(struct rd *r, size_t n)
{
	if (r->err || n > r->len - r->off) {
		r->err = 1;
		return 0;
	}
	return 1;
}

static inline uint8_t rd_u8(struct rd *r)
{
	if (!rd_need(r, 1))
		return 0;
	return r->p[r->off++];
}

static inline uint16_t rd_u16(struct rd *r)
{
	if (!rd_need(r, 2))
		return 0;
	uint16_t v = (uint16_t)((r->p[r->off] << 8) | r->p[r->off + 1]);
	r->off += 2;
	return v;
}

static inline uint16_t rd_u16le(struct rd *r)
{
	if (!rd_need(r, 2))
		return 0;
	uint16_t v = (uint16_t)((r->p[r->off + 1] << 8) | r->p[r->off]);
	r->off += 2;
	return v;
}

static inline uint32_t rd_u32(struct rd *r)
{
	if (!rd_need(r, 4))
		return 0;
	const uint8_t *q = r->p + r->off;
	uint32_t v = ((uint32_t)q[0] << 24) | ((uint32_t)q[1] << 16) |
		     ((uint32_t)q[2] << 8) | (uint32_t)q[3];
	r->off += 4;
	return v;
}

/* Copies n bytes into dst (dst must hold n bytes). On error dst is zeroed. */
static inline int rd_bytes(struct rd *r, void *dst, size_t n)
{
	if (!rd_need(r, n)) {
		if (dst && n)
			memset(dst, 0, n);
		return 0;
	}
	if (n)
		memcpy(dst, r->p + r->off, n); /* n > 0 implies r->p != NULL */
	r->off += n;
	return 1;
}

/* Returns a pointer to the next n bytes and advances, or NULL. */
static inline const uint8_t *rd_ptr(struct rd *r, size_t n)
{
	static const uint8_t rd_empty[1];
	if (!rd_need(r, n))
		return NULL;
	if (!r->p)
		return rd_empty; /* n == 0 here */
	const uint8_t *q = r->p + r->off;
	r->off += n;
	return q;
}

static inline int rd_skip(struct rd *r, size_t n)
{
	if (!rd_need(r, n))
		return 0;
	r->off += n;
	return 1;
}

/* Sub-reader over the next n bytes; the parent advances past them. */
static inline struct rd rd_sub(struct rd *r, size_t n)
{
	const uint8_t *q = rd_ptr(r, n);
	if (!q) {
		struct rd bad = { NULL, 0, 0, 1 };
		return bad;
	}
	return rd_init(q, n);
}

/* Sub-reader over everything that is left. */
static inline struct rd rd_rest(struct rd *r)
{
	return rd_sub(r, rd_left(r));
}

#endif
