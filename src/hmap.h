/* Open-addressing hash map from a short byte key (<= 24 bytes) to a size_t
 * value (typically an index into a vector). */
#ifndef NM_HMAP_H
#define NM_HMAP_H

#include <stddef.h>
#include <stdint.h>

#define HMAP_KEYMAX 24

struct hmap_slot {
	uint8_t used;
	uint8_t klen;
	uint8_t key[HMAP_KEYMAX];
	size_t val;
};

struct hmap {
	struct hmap_slot *slots;
	size_t cap, n;
};

void hmap_init(struct hmap *m);
void hmap_free(struct hmap *m);
/* Returns a pointer to the value, or NULL. */
size_t *hmap_get(const struct hmap *m, const void *key, size_t klen);
/* Inserts if missing (value set to `val`); returns pointer to the value and
 * sets *created. */
size_t *hmap_put(struct hmap *m, const void *key, size_t klen, size_t val, int *created);

#endif
