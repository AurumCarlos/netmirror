/* libFuzzer target: JSON reader, writer round trip, YAML writer and the
 * model readers (show, redact, export) on arbitrary documents. */
#include "export.h"
#include "json.h"
#include "redact.h"
#include "show.h"
#include "yaml.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct json *j = json_parse((const char *)data, size, NULL, 0);
	if (!j)
		return 0;
	char *a = json_dump(j, 1);
	struct json *k = json_parse(a, strlen(a), NULL, 0);
	if (!k)
		__builtin_trap();
	char *b = json_dump(k, 1);
	if (strcmp(a, b))
		__builtin_trap(); /* dump(parse(dump(x))) must be stable */
	char *y = yaml_dump(j);
	free(y);
	FILE *devnull = fopen("/dev/null", "w");
	if (devnull) {
		nm_show_text(devnull, j, 0);
		fclose(devnull);
	}
	char *d = nm_show_dot(j, 0);
	free(d);
	if (json_get_str(j, "redaction_salt"))
		nm_redact(j);
	free(a);
	free(b);
	json_free(j);
	json_free(k);
	return 0;
}
