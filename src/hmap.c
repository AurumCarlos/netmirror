#include "hmap.h"
#include "util.h"

#include <stdlib.h>
#include <string.h>

void hmap_init(struct hmap *m)
{
	m->slots = NULL;
	m->cap = m->n = 0;
}

void hmap_free(struct hmap *m)
{
	free(m->slots);
	hmap_init(m);
}

static size_t find(const struct hmap *m, const void *key, size_t klen)
{
	size_t i = (size_t)fnv1a64(key, klen, 0) & (m->cap - 1);
	for (;;) {
		const struct hmap_slot *s = &m->slots[i];
		if (!s->used || (s->klen == klen && !memcmp(s->key, key, klen)))
			return i;
		i = (i + 1) & (m->cap - 1);
	}
}

size_t *hmap_get(const struct hmap *m, const void *key, size_t klen)
{
	if (!m->cap || klen > HMAP_KEYMAX)
		return NULL;
	struct hmap_slot *s = &m->slots[find(m, key, klen)];
	return s->used ? &s->val : NULL;
}

static void grow(struct hmap *m)
{
	struct hmap old = *m;
	m->cap = old.cap ? old.cap * 2 : 64;
	m->slots = xcalloc(m->cap, sizeof(*m->slots));
	m->n = 0;
	for (size_t i = 0; i < old.cap; i++) {
		if (old.slots[i].used) {
			struct hmap_slot *s = &m->slots[find(m, old.slots[i].key, old.slots[i].klen)];
			*s = old.slots[i];
			m->n++;
		}
	}
	free(old.slots);
}

size_t *hmap_put(struct hmap *m, const void *key, size_t klen, size_t val, int *created)
{
	if (klen > HMAP_KEYMAX)
		nm_die("hmap key too long");
	if ((m->n + 1) * 10 > m->cap * 7)
		grow(m);
	struct hmap_slot *s = &m->slots[find(m, key, klen)];
	if (created)
		*created = !s->used;
	if (!s->used) {
		s->used = 1;
		s->klen = (uint8_t)klen;
		memcpy(s->key, key, klen);
		s->val = val;
		m->n++;
	}
	return &s->val;
}
