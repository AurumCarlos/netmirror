#ifndef NM_REDACT_H
#define NM_REDACT_H

#include <stddef.h>
#include <stdint.h>

#include "json.h"

/* Redacts the model in place (see redact.c). Returns -1 on error. */
int nm_redact(struct json *model);
uint64_t nm_siphash(const uint8_t key[16], const void *data, size_t len);

#endif
