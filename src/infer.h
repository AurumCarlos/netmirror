#ifndef NM_INFER_H
#define NM_INFER_H

#include "json.h"
#include "observe.h"

#define NM_MODEL_FORMAT "netmirror-model"
#define NM_MODEL_VERSION 1

/* Builds the model (docs/MODEL.md) from aggregated observations.
 * salt_hex (32 hex chars) is stored for --redact; NULL generates one. */
struct json *nm_infer(const struct obs *o, const char *salt_hex);

/* Fills 16 random bytes as 32 hex chars + NUL. */
int nm_random_salt(char out[33]);

#endif
