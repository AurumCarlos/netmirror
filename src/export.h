#ifndef NM_EXPORT_H
#define NM_EXPORT_H

#include "json.h"

struct export_opts {
	const char *dir;
	const char *name;
	double min_conf;
};

int export_name_ok(const char *name);
int nm_export_clab(const struct json *model, const struct export_opts *o);
int nm_export_gns3(const struct json *model, const struct export_opts *o);

#endif
