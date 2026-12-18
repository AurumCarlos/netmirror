/* libFuzzer target: cdp dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_cdp out;
	(void)nm_cdp_parse(data, size, &out);
	return 0;
}
