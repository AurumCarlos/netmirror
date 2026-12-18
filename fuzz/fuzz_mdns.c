/* libFuzzer target: mdns dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_mdns out;
	(void)nm_mdns_parse(data, size, &out);
	return 0;
}
