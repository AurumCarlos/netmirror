#include "pcapin.h"
#include "decode.h"
#include "util.h"

#include <pcap/pcap.h>
#include <string.h>

int nm_read_capture(struct obs *o, const char *path)
{
	char errbuf[PCAP_ERRBUF_SIZE];
	errbuf[0] = 0;
	pcap_t *p = pcap_open_offline_with_tstamp_precision(path, PCAP_TSTAMP_PRECISION_NANO, errbuf);
	if (!p) {
		nm_err("cannot read %s: %s", path, errbuf);
		return -1;
	}
	int lt = pcap_datalink(p);
	if (!nm_linktype_supported(lt)) {
		nm_err("%s: unsupported link type %d (%s); supported: Ethernet, Linux cooked, raw IP",
		       path, lt, pcap_datalink_val_to_name(lt) ? pcap_datalink_val_to_name(lt) : "?");
		pcap_close(p);
		return -1;
	}
	int have = 0;
	for (int i = 0; i < o->nlinktypes; i++)
		if (o->linktypes[i] == lt)
			have = 1;
	if (!have && o->nlinktypes < 8)
		o->linktypes[o->nlinktypes++] = lt;
	if (o->nfiles < 16)
		o->files[o->nfiles++] = xstrdup(path);

	struct pcap_pkthdr *h;
	const u_char *data;
	int rc;
	while ((rc = pcap_next_ex(p, &h, &data)) == 1) {
		double ts = (double)h->ts.tv_sec + (double)h->ts.tv_usec / 1e9;
		nm_decode(o, lt, ts, data, h->caplen, h->len);
	}
	if (rc == PCAP_ERROR) {
		/* a truncated last packet is common when a capture was killed */
		nm_warn("%s: %s (keeping %llu packets read so far)", path, pcap_geterr(p),
			(unsigned long long)o->frames);
	}
	pcap_close(p);
	return 0;
}
