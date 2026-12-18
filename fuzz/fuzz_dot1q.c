/* libFuzzer target: dot1q dissector. */
#include "dissect/dissect.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static struct nm_dot1q out;
	(void)nm_dot1q_parse(data, size, 0x8100, &out);
	return 0;
}
