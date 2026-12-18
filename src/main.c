/* netmirror command line. */
#include "capture.h"
#include "export.h"
#include "infer.h"
#include "json.h"
#include "observe.h"
#include "pcapin.h"
#include "redact.h"
#include "show.h"
#include "util.h"

#include <getopt.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(FILE *f)
{
	fputs("usage: netmirror <command> [options]\n"
	      "\n"
	      "Passively observe a local network, infer its topology and services, and\n"
	      "generate a lab that reproduces it. Use only on networks you own or are\n"
	      "authorised to analyse.\n"
	      "\n"
	      "commands:\n"
	      "  capture -i IFACE [-d SECONDS] [-c COUNT] [-f BPF] [-s SNAPLEN] [--no-promisc] [-q]\n"
	      "          [-o FILE.pcapng]      passive capture (never transmits)\n"
	      "  infer CAPTURE... [-o MODEL.json]\n"
	      "                                build a model from pcap/pcapng files\n"
	      "  show MODEL.json [--redact] [--min-confidence X] [--dot FILE|-] [--json]\n"
	      "                                summarise a model\n"
	      "  export MODEL.json --format containerlab|gns3 -o DIR [--redact] [--name LAB]\n"
	      "          [--min-confidence X]  generate a lab\n"
	      "  version                       print the version\n"
	      "\n"
	      "Run `netmirror <command> --help` for details.\n",
	      f);
}

static int parse_conf(const char *s, double *out)
{
	char *end;
	double v = strtod(s, &end);
	if (*end || v < 0 || v > 1) {
		nm_err("--min-confidence must be a number between 0 and 1");
		return -1;
	}
	*out = v;
	return 0;
}

static int cmd_capture(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "interface", required_argument, 0, 'i' }, { "duration", required_argument, 0, 'd' },
		{ "count", required_argument, 0, 'c' },     { "filter", required_argument, 0, 'f' },
		{ "snaplen", required_argument, 0, 's' },   { "output", required_argument, 0, 'o' },
		{ "no-promisc", no_argument, 0, 'P' },      { "quiet", no_argument, 0, 'q' },
		{ "help", no_argument, 0, 'h' },            { 0, 0, 0, 0 },
	};
	struct capture_opts o;
	memset(&o, 0, sizeof(o));
	o.promisc = 1;
	o.out = "capture.pcapng";
	int c;
	char *end;
	while ((c = getopt_long(argc, argv, "i:d:c:f:s:o:qh", lo, NULL)) != -1) {
		switch (c) {
		case 'i': o.iface = optarg; break;
		case 'd':
			o.duration = strtod(optarg, &end);
			if (*end || o.duration < 0) {
				nm_err("bad duration '%s'", optarg);
				return 2;
			}
			break;
		case 'c':
			o.count = strtoull(optarg, &end, 10);
			if (*end) {
				nm_err("bad count '%s'", optarg);
				return 2;
			}
			break;
		case 'f': o.filter = optarg; break;
		case 's':
			o.snaplen = (int)strtol(optarg, &end, 10);
			if (*end || o.snaplen < 64 || o.snaplen > 262144) {
				nm_err("snaplen must be between 64 and 262144");
				return 2;
			}
			break;
		case 'o': o.out = optarg; break;
		case 'P': o.promisc = 0; break;
		case 'q': o.quiet = 1; break;
		case 'h':
			puts("usage: netmirror capture -i IFACE [-d SECONDS] [-c COUNT] [-f BPF]\n"
			     "                         [-s SNAPLEN] [--no-promisc] [-q] [-o FILE.pcapng]\n"
			     "\n"
			     "Captures passively: nothing is ever transmitted. Needs CAP_NET_RAW (and\n"
			     "CAP_NET_ADMIN for promiscuous mode); privileges are dropped as soon as\n"
			     "the interface is open, and a seccomp filter forbids sending packets.\n"
			     "  -i, --interface IFACE   interface to listen on\n"
			     "  -d, --duration SECONDS  stop after this long (default: until Ctrl-C)\n"
			     "  -c, --count N           stop after N packets\n"
			     "  -f, --filter BPF        capture filter (tcpdump syntax)\n"
			     "  -s, --snaplen BYTES     bytes kept per packet (default 262144)\n"
			     "      --no-promisc        do not enable promiscuous mode\n"
			     "  -q, --quiet             no progress line on standard error\n"
			     "  -o, --output FILE       pcapng output, '-' for stdout (default capture.pcapng)");
			return 0;
		default:
			return 2;
		}
	}
	if (!o.iface) {
		nm_err("capture: -i IFACE is required");
		return 2;
	}
	if (optind < argc) {
		nm_err("capture: unexpected argument '%s'", argv[optind]);
		return 2;
	}
	return nm_capture(&o) == 0 ? 0 : 1;
}

static int write_out(const char *path, const char *data)
{
	if (!path || !strcmp(path, "-")) {
		if (fputs(data, stdout) == EOF || fflush(stdout) != 0) {
			nm_perr("write to stdout");
			return -1;
		}
		return 0;
	}
	return write_file(path, data, strlen(data), 0644);
}

static int cmd_infer(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "output", required_argument, 0, 'o' }, { "salt", required_argument, 0, 'S' },
		{ "help", no_argument, 0, 'h' },         { 0, 0, 0, 0 },
	};
	const char *out = NULL, *salt = NULL;
	int c;
	while ((c = getopt_long(argc, argv, "o:h", lo, NULL)) != -1) {
		switch (c) {
		case 'o': out = optarg; break;
		case 'S': salt = optarg; break;
		case 'h':
			puts("usage: netmirror infer CAPTURE... [-o MODEL.json] [--salt HEX32]\n"
			     "\n"
			     "Reads pcap or pcapng files (Ethernet, Linux cooked or raw IP) and writes\n"
			     "the inferred model as JSON (docs/MODEL.md). Works offline, needs no\n"
			     "privileges. Default output: standard output.\n"
			     "  -o, --output FILE   model output ('-' for stdout)\n"
			     "  --salt HEX32        redaction key (32 lowercase hex digits) instead of a\n"
			     "                      random one, for reproducible redacted output in tests");
			return 0;
		default:
			return 2;
		}
	}
	if (optind >= argc) {
		nm_err("infer: at least one capture file is required");
		return 2;
	}
	if (salt && (strlen(salt) != 32 || strspn(salt, "0123456789abcdef") != 32)) {
		nm_err("--salt must be 32 lowercase hex characters");
		return 2;
	}
	struct obs o;
	obs_init(&o);
	int rc = 0;
	for (int i = optind; i < argc; i++)
		if (nm_read_capture(&o, argv[i]) != 0)
			rc = 1;
	if (rc) {
		obs_free(&o);
		return 1;
	}
	struct json *m = nm_infer(&o, salt);
	obs_free(&o);
	char *txt = json_dump(m, 1);
	json_free(m);
	rc = write_out(out, txt) == 0 ? 0 : 1;
	free(txt);
	return rc;
}

static struct json *load_model(const char *path)
{
	size_t len;
	char *txt = read_file(path, &len);
	if (!txt)
		return NULL;
	char err[160];
	struct json *m = json_parse(txt, len, err, sizeof(err));
	free(txt);
	if (!m) {
		nm_err("%s: invalid JSON: %s", path, err);
		return NULL;
	}
	const char *fmt = json_get_str(m, "format");
	double ver = json_get_num(m, "version", -1);
	if (!fmt || strcmp(fmt, NM_MODEL_FORMAT) || ver != NM_MODEL_VERSION ||
	    !json_get_arr(m, "entities") || !json_get_arr(m, "links")) {
		nm_err("%s: not a netmirror model version %d", path, NM_MODEL_VERSION);
		json_free(m);
		return NULL;
	}
	/* every entity must have the fields the readers rely on */
	const struct json *ents = json_get_arr(m, "entities");
	for (size_t i = 0; i < json_len(ents); i++) {
		const struct json *e = json_at(ents, i);
		if (!json_get_str(e, "id") || !json_get_str(e, "type") ||
		    !json_get(e, "confidence") || json_get(e, "confidence")->t != J_NUM) {
			nm_err("%s: entity %zu lacks id, type or confidence", path, i);
			json_free(m);
			return NULL;
		}
		if (!strcmp(json_get_str(e, "type"), "host") && !json_get_str(e, "location")) {
			nm_err("%s: host entity %zu lacks location", path, i);
			json_free(m);
			return NULL;
		}
	}
	const struct json *links = json_get_arr(m, "links");
	for (size_t i = 0; i < json_len(links); i++) {
		const struct json *l = json_at(links, i);
		if (!json_get_str(l, "from") || !json_get_str(l, "to") || !json_get_str(l, "kind")) {
			nm_err("%s: link %zu lacks from, to or kind", path, i);
			json_free(m);
			return NULL;
		}
	}
	return m;
}

static int cmd_show(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "redact", no_argument, 0, 'r' },
		{ "min-confidence", required_argument, 0, 'm' },
		{ "dot", required_argument, 0, 'd' },
		{ "json", no_argument, 0, 'j' },
		{ "help", no_argument, 0, 'h' },
		{ 0, 0, 0, 0 },
	};
	int redact = 0, as_json = 0;
	double minc = 0.2;
	const char *dot = NULL;
	int c;
	while ((c = getopt_long(argc, argv, "rm:d:jh", lo, NULL)) != -1) {
		switch (c) {
		case 'r': redact = 1; break;
		case 'm':
			if (parse_conf(optarg, &minc))
				return 2;
			break;
		case 'd': dot = optarg; break;
		case 'j': as_json = 1; break;
		case 'h':
			puts("usage: netmirror show MODEL.json [--redact] [--min-confidence X]\n"
			     "                      [--dot FILE|-] [--json]\n"
			     "\n"
			     "  --redact            replace MACs, names and public IPs with stable pseudonyms\n"
			     "  --min-confidence X  hide deductions below X (default 0.2)\n"
			     "  --dot FILE          write a Graphviz graph ('-' for stdout, then no text)\n"
			     "  --json              print the (possibly redacted) model as JSON");
			return 0;
		default:
			return 2;
		}
	}
	if (optind + 1 != argc) {
		nm_err("show: exactly one model file is required");
		return 2;
	}
	struct json *m = load_model(argv[optind]);
	if (!m)
		return 1;
	if (redact && nm_redact(m) != 0) {
		json_free(m);
		return 1;
	}
	int rc = 0;
	if (dot) {
		char *g = nm_show_dot(m, minc);
		rc = write_out(dot, g) == 0 ? 0 : 1;
		free(g);
	}
	if (as_json) {
		char *t = json_dump(m, 1);
		rc |= write_out(NULL, t) == 0 ? 0 : 1;
		free(t);
	} else if (!dot || strcmp(dot, "-")) {
		nm_show_text(stdout, m, minc);
		if (fflush(stdout) != 0) {
			nm_perr("write to stdout");
			rc = 1;
		}
	}
	json_free(m);
	return rc;
}

static int cmd_export(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "format", required_argument, 0, 'F' },
		{ "output", required_argument, 0, 'o' },
		{ "redact", no_argument, 0, 'r' },
		{ "name", required_argument, 0, 'n' },
		{ "min-confidence", required_argument, 0, 'm' },
		{ "help", no_argument, 0, 'h' },
		{ 0, 0, 0, 0 },
	};
	struct export_opts eo;
	memset(&eo, 0, sizeof(eo));
	eo.min_conf = 0.5;
	eo.name = "netmirror";
	const char *fmt = NULL;
	int redact = 0, c;
	while ((c = getopt_long(argc, argv, "F:o:rn:m:h", lo, NULL)) != -1) {
		switch (c) {
		case 'F': fmt = optarg; break;
		case 'o': eo.dir = optarg; break;
		case 'r': redact = 1; break;
		case 'n': eo.name = optarg; break;
		case 'm':
			if (parse_conf(optarg, &eo.min_conf))
				return 2;
			break;
		case 'h':
			puts("usage: netmirror export MODEL.json --format containerlab|gns3 -o DIR\n"
			     "                        [--redact] [--name LAB] [--min-confidence X]\n"
			     "\n"
			     "  --format F          containerlab (topology.clab.yml) or gns3 (.gns3 project)\n"
			     "  -o, --output DIR    output directory (created if needed)\n"
			     "  --redact            pseudonymise MACs, names and public IPs\n"
			     "  --name LAB          lab name (default netmirror)\n"
			     "  --min-confidence X  reproduce only deductions >= X (default 0.5); the rest\n"
			     "                      is listed in LIMITATIONS.md");
			return 0;
		default:
			return 2;
		}
	}
	if (optind + 1 != argc || !fmt || !eo.dir) {
		nm_err("export: MODEL.json, --format and -o DIR are required");
		return 2;
	}
	if (!export_name_ok(eo.name)) {
		nm_err("--name may only contain letters, digits, '-' and '_' (max 40)");
		return 2;
	}
	struct json *m = load_model(argv[optind]);
	if (!m)
		return 1;
	if (redact && nm_redact(m) != 0) {
		json_free(m);
		return 1;
	}
	int rc;
	if (!strcmp(fmt, "containerlab") || !strcmp(fmt, "clab"))
		rc = nm_export_clab(m, &eo);
	else if (!strcmp(fmt, "gns3"))
		rc = nm_export_gns3(m, &eo);
	else {
		nm_err("unknown format '%s' (containerlab or gns3)", fmt);
		rc = -1;
	}
	json_free(m);
	return rc == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
	if (argc < 2) {
		usage(stderr);
		return 2;
	}
	const char *cmd = argv[1];
	argc--;
	argv++;
	if (!strcmp(cmd, "capture"))
		return cmd_capture(argc, argv);
	if (!strcmp(cmd, "infer"))
		return cmd_infer(argc, argv);
	if (!strcmp(cmd, "show"))
		return cmd_show(argc, argv);
	if (!strcmp(cmd, "export"))
		return cmd_export(argc, argv);
	if (!strcmp(cmd, "version") || !strcmp(cmd, "--version")) {
		puts("netmirror " NM_VERSION);
		return 0;
	}
	if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
		usage(stdout);
		return 0;
	}
	nm_err("unknown command '%s'", cmd);
	usage(stderr);
	return 2;
}
