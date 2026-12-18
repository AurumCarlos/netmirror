#ifndef NM_CAPTURE_H
#define NM_CAPTURE_H

#include <stdint.h>

struct capture_opts {
	const char *iface;
	const char *out;      /* pcapng path, "-" for stdout */
	const char *filter;   /* BPF, optional */
	double duration;      /* seconds, 0 = until interrupted */
	uint64_t count;       /* packets, 0 = unlimited */
	int snaplen;
	int promisc;
	int quiet;
};

int nm_capture(const struct capture_opts *o);

#endif
