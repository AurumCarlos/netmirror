#ifndef NM_SHOW_H
#define NM_SHOW_H

#include <stdio.h>

#include "json.h"

/* Text summary of a model; entities below minc are hidden. */
int nm_show_text(FILE *f, const struct json *model, double minc);
/* Graphviz (undirected) description of the model. */
char *nm_show_dot(const struct json *model, double minc);

#endif
