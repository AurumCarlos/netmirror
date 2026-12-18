/* libFuzzer target: ospf dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_ospf out;
	(void)nm_ospf_parse(data, size, &out);
	return 0;
}
