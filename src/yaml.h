/* YAML writer: emits a JSON DOM as block-style YAML 1.2. Strings are quoted
 * whenever a plain scalar could be misread (numbers, booleans, null, special
 * characters, leading/trailing spaces...). */
#ifndef NM_YAML_H
#define NM_YAML_H

#include "json.h"

char *yaml_dump(const struct json *j);
/* Appends s as a YAML scalar (plain if safe, double-quoted otherwise). */
struct sb;
void yaml_scalar(struct sb *b, const char *s);

#endif
