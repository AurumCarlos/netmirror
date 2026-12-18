#ifndef NM_PCAPIN_H
#define NM_PCAPIN_H

#include "observe.h"

/* Reads a pcap or pcapng file (anything libpcap opens) into the
 * observation tables. Returns 0, or -1 with a message printed. */
int nm_read_capture(struct obs *o, const char *path);

#endif
