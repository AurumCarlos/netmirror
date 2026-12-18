#include "export.h"
#include "util.h"
#include <string.h>
int export_name_ok(const char *n) { return n && strlen(n) > 0 && strlen(n) <= 40 && strspn(n, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == strlen(n); }
int nm_export_clab(const struct json *m, const struct export_opts *o) { (void)m; (void)o; nm_err("not yet"); return -1; }
int nm_export_gns3(const struct json *m, const struct export_opts *o) { (void)m; (void)o; nm_err("not yet"); return -1; }
