/* main.cpp - wan6mon: WAN IPv6 watchdog for OPNsense / FreeBSD
 *
 * SPDX-License-Identifier: ISC
 */
#include "asyncproc.h"
#include "capture.h"
#include "clock.h"
#include "config.h"
#include "dhcpv6.h"
#include "log.h"
#include "monitor.h"
#include "netinfo.h"
#include "recovery.h"
#include "strutil.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <getopt.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>

#ifndef WAN6MON_VERSION
#define WAN6MON_VERSION "1.0"
#endif

using namespace wm;

static const char *DEFAULT_CONFIG = "/usr/local/etc/wan6mon.conf";

static void
usage(const char *argv0)
{
	printf("wan6mon %s - keeps the WAN's IPv6 (DHCPv6-PD) coming back\n\n",
	    WAN6MON_VERSION);
	printf("usage: %s [options]\n\n", argv0);
	printf("  -c, --config FILE     configuration file (default %s)\n",
	    DEFAULT_CONFIG);
	printf("  -f, --foreground      stay in the foreground (log to stderr)\n");
	printf("  -b, --daemon          detach and run as a daemon\n");
	printf("  -d, --debug           verbose logging\n");
	printf("  -n, --dry-run         log the commands instead of running them\n");
	printf("  -i, --interface IF    override wan_interface\n");
	printf("  -l, --log-file FILE   also append to FILE\n");
	printf("  -p, --pid-file FILE   override pid_file ('' disables it)\n");
	printf("      --facility NAME   syslog facility (default daemon)\n");
	printf("      --pcap-dir DIR    save the packets of every recovery to DIR\n");
	printf("      --pcap-keep N     keep only the N newest capture files\n");
	printf("      --set KEY=VALUE   override one configuration key\n");
	printf("\nactions:\n");
	printf("  -C, --check           print the health once (exit 0 healthy, 1 broken)\n");
	printf("  -s, --status          print interfaces, addresses and routes\n");
	printf("  -t, --test            run one recovery cycle now and exit\n");
	printf("  -r, --read FILE       analyse a .pcap file (implies -t -n)\n");
	printf("  -v, --version         print the version\n");
	printf("  -h, --help            this text\n");
	printf("\nThe daemon monitors the WAN interface and, when the global IPv6\n");
	printf("address disappears, listens for DHCPv6 on it (libpcap) and runs\n");
	printf("`configctl interface reconfigure wan` until the server answers.\n");
}

static void
on_signal(int sig)
{
	Monitor *m = Monitor::self();
	if (m == nullptr)
		return;
	switch (sig) {
	case SIGTERM:
	case SIGINT:
		m->request_stop();
		break;
	case SIGHUP:
		m->request_reload();
		break;
	case SIGUSR1:
		m->request_status();
		break;
	case SIGUSR2:
		m->request_force();
		break;
	default:
		break;
	}
}

static void
install_signals()
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = SA_RESTART;
	for (int sig : { SIGHUP, SIGINT, SIGTERM, SIGUSR1, SIGUSR2 })
		sigaction(sig, &sa, nullptr);
	signal(SIGPIPE, SIG_IGN);
}

static int
become_daemon(std::string &err)
{
	pid_t pid = fork();
	if (pid < 0) {
		err = format("fork: %s", strerror(errno));
		return -1;
	}
	if (pid > 0)
		_exit(0);		/* parent is done */
	setsid();
	(void)chdir("/");
	umask(022);
	int fd = open("/dev/null", O_RDWR);
	if (fd >= 0) {
		dup2(fd, STDIN_FILENO);
		dup2(fd, STDOUT_FILENO);
		dup2(fd, STDERR_FILENO);
		if (fd > 2)
			close(fd);
	}
	return 0;
}

/* --- one-shot commands ---------------------------------------------------- */

static void
print_routes(const Snapshot &s)
{
	for (int fam : { AF_INET, AF_INET6 }) {
		const Route *r = s.def_route(fam);
		printf("  default %s route: ", fam == AF_INET ? "IPv4" : "IPv6");
		if (r == nullptr) {
			printf("none\n");
			continue;
		}
		std::string ifn;
		for (const auto &kv : s.ifs)
			if (kv.second.index == r->index)
				ifn = kv.first;
		printf("dev %s via %s (metric %d, flags 0x%x)\n",
		    ifn.empty() ? "?" : ifn.c_str(), r->gw.c_str(), r->metric,
		    r->flags);
	}
}

static int
do_status(const Config &cfg)
{
	Snapshot s = take_snapshot();
	if (!s.err.empty())
		fprintf(stderr, "warning: %s\n", s.err.c_str());
	std::string wan = resolve_wan(cfg, s);
	printf("wan6mon %s status\n", WAN6MON_VERSION);
	printf("config: %s\n", cfg.describe().c_str());
	printf("wan interface: %s\n", wan.empty() ? "(unknown)" : wan.c_str());
	printf("interfaces:\n");
	for (const auto &kv : s.ifs)
		printf("  %s\n", describe_if(kv.second).c_str());
	print_routes(s);
	printf("global IPv6: %s\n",
	    s.all_global_v6().empty() ? "none" : s.all_global_v6().c_str());
	Health h = evaluate_health(cfg, s);
	printf("health: %s\n", h.text().c_str());
	if (!cfg.state_file.empty()) {
		FILE *f = fopen(cfg.state_file.c_str(), "r");
		if (f != nullptr) {
			char line[512];
			printf("state file (%s):\n", cfg.state_file.c_str());
			while (fgets(line, sizeof(line), f) != nullptr)
				printf("  %s", line);
			fclose(f);
		}
	}
	return h.ok ? 0 : 1;
}

static int
do_check(const Config &cfg)
{
	Snapshot s = take_snapshot();
	if (!s.err.empty())
		fprintf(stderr, "warning: %s\n", s.err.c_str());
	Health h = evaluate_health(cfg, s);
	printf("%s\n", h.text().c_str());
	if (h.ok)
		return 0;
	printf("recovery needed: %s\n", h.reason.c_str());
	return 1;
}

static void
print_outcome(Recovery::Outcome o, const RecoveryStats &st)
{
	printf("recovery %s: reason='%s' rounds=%d packets=%llu client=%llu "
	    "server=%llu advertise=%llu reply=%llu assignment=%llu\n",
	    Recovery::outcome_name(o), st.reason.c_str(), st.rounds,
	    (unsigned long long)st.pkts, (unsigned long long)st.client_pkts,
	    (unsigned long long)st.server_pkts,
	    (unsigned long long)st.advertises,
	    (unsigned long long)st.replies,
	    (unsigned long long)st.assignments);
	if (!st.assignment.empty())
		printf("assignment: %s\n", st.assignment.c_str());
}

/* -r FILE: feed a pcap through the recovery engine, with a synthetic clock. */
static int
do_replay(Config &cfg)
{
	struct stat sb;
	if (stat(cfg.replay_file.c_str(), &sb) != 0) {
		fprintf(stderr, "cannot read %s\n", cfg.replay_file.c_str());
		return 2;
	}
	log_init("wan6mon", true, cfg.debug, cfg.facility, cfg.log_file);
	Snapshot s = take_snapshot();
	Recovery rec(cfg, nullptr, nullptr);
	rec.begin("replay of " + cfg.replay_file, resolve_wan(cfg, s), 0.0);

	double now = 0;
	int guard = 0;
	while (rec.active() && guard++ < 100000) {
		Recovery::Outcome o = rec.step(now, true, true, nullptr);
		if (o != Recovery::Outcome::Running) {
			print_outcome(o, rec.stats());
			return o == Recovery::Outcome::Success ? 0 : 1;
		}
		now += cfg.replay_pace;
	}
	fprintf(stderr, "replay did not terminate\n");
	return 3;
}

/* -t: one live recovery cycle, then exit. */
static int
do_test_recovery(Config &cfg)
{
	log_init("wan6mon", true, cfg.debug, cfg.facility, cfg.log_file);
	Snapshot s = take_snapshot();
	std::string wan = resolve_wan(cfg, s);
	if (wan.empty()) {
		LOGE("cannot determine the WAN interface");
		return 2;
	}
	Recovery rec(cfg,
	    [&cfg](std::string &why) {
		    Health h = evaluate_health(cfg, take_snapshot());
		    why = h.reason;
		    return h.ok;
	    },
	    nullptr);
	rec.begin("requested with --test", wan, now_mono());
	while (rec.active()) {
		struct pollfd pfds[2];
		nfds_t n = 0;
		int fd = rec.pcap_fd();
		if (fd >= 0) {
			pfds[n].fd = fd;
			pfds[n].events = POLLIN;
			pfds[n].revents = 0;
			n++;
		}
		int cfd = rec.proc_fd();
		if (cfd >= 0) {
			pfds[n].fd = cfd;
			pfds[n].events = POLLIN;
			pfds[n].revents = 0;
			n++;
		}
		double now = now_mono();
		int to = poll_timeout(rec.next_deadline(now), now, 1000);
		if (poll(pfds, n, to) < 0 && errno != EINTR)
			LOGD("poll: %s", strerror(errno));
		bool pcap_ready = false;
		bool proc_ready = false;
		for (nfds_t i = 0; i < n; i++) {
			if (!(pfds[i].revents &
			    (POLLIN | POLLERR | POLLHUP | POLLNVAL)))
				continue;
			if (pfds[i].fd == fd)
				pcap_ready = true;
			else if (pfds[i].fd == cfd)
				proc_ready = true;
		}
		Snapshot sn = take_snapshot();
		Recovery::Outcome o = rec.step(now, pcap_ready, proc_ready,
		    wan.empty() ? nullptr : sn.find(wan));
		if (o != Recovery::Outcome::Running) {
			print_outcome(o, rec.stats());
			return o == Recovery::Outcome::Success ? 0 : 1;
		}
	}
	return 1;
}

/* --- main --------------------------------------------------------------- */

enum class Mode { Daemon, Check, Status, Test, Replay };

int
main(int argc, char **argv)
{
	Config cfg;
	std::string config_path = DEFAULT_CONFIG;
	std::vector<std::pair<std::string, std::string>> sets;
	struct stat sb;
	int want_foreground = -1;	/* -1 unset, 0 daemon, 1 foreground */
	Mode mode = Mode::Daemon;

	static struct option lopts[] = {
		{ "config", required_argument, nullptr, 'c' },
		{ "foreground", no_argument, nullptr, 'f' },
		{ "daemon", no_argument, nullptr, 'b' },
		{ "debug", no_argument, nullptr, 'd' },
		{ "dry-run", no_argument, nullptr, 'n' },
		{ "interface", required_argument, nullptr, 'i' },
		{ "log-file", required_argument, nullptr, 'l' },
		{ "pid-file", required_argument, nullptr, 'p' },
		{ "check", no_argument, nullptr, 'C' },
		{ "status", no_argument, nullptr, 's' },
		{ "test", no_argument, nullptr, 't' },
		{ "read", required_argument, nullptr, 'r' },
		{ "version", no_argument, nullptr, 'v' },
		{ "help", no_argument, nullptr, 'h' },
		{ "facility", required_argument, nullptr, 1 },
		{ "pcap-dir", required_argument, nullptr, 2 },
		{ "pcap-keep", required_argument, nullptr, 3 },
		{ "set", required_argument, nullptr, 4 },
		{ "replay-pace", required_argument, nullptr, 5 },
		{ "no-replay-loop", no_argument, nullptr, 6 },
		{ "no-pid-file", no_argument, nullptr, 7 },
		{ nullptr, 0, nullptr, 0 }
	};

	int ch;
	auto override_later = [&](const char *k, const char *v) {
		sets.emplace_back(k, v);
	};
	while ((ch = getopt_long(argc, argv, "c:fbndi:l:p:Cstr:vh", lopts,
	    nullptr)) != -1) {
		std::string e;
		switch (ch) {
		case 'c':
			config_path = optarg;
			break;
		case 'f':
			want_foreground = 1;
			break;
		case 'b':
			want_foreground = 0;
			break;
		case 'd':
			override_later("debug", "true");
			break;
		case 'n':
			override_later("dry_run", "true");
			break;
		case 'i':
			override_later("wan_interface", optarg);
			break;
		case 'l':
			override_later("log_file", optarg);
			break;
		case 'p':
			override_later("pid_file", optarg);
			break;
		case 'C':
			mode = Mode::Check;
			break;
		case 's':
			mode = Mode::Status;
			break;
		case 't':
			mode = Mode::Test;
			break;
		case 'r':
			mode = Mode::Replay;
			cfg.replay_file = optarg;
			break;
		case 'v':
			printf("wan6mon %s\n", WAN6MON_VERSION);
			return 0;
		case 'h':
			usage(argv[0]);
			return 0;
		case 1:
			override_later("facility", optarg);
			break;
		case 2:
			override_later("pcap_save_dir", optarg);
			break;
		case 3:
			override_later("pcap_save_keep", optarg);
			break;
		case 4: {
			std::string a = optarg;
			size_t eq = a.find('=');
			if (eq == std::string::npos) {
				fprintf(stderr,
				    "--set wants KEY=VALUE, got '%s'\n",
				    optarg);
				return 2;
			}
			sets.emplace_back(a.substr(0, eq), a.substr(eq + 1));
			break;
		}
		case 5:
			override_later("replay_pace", optarg);
			break;
		case 6:
			override_later("replay_loop", "false");
			break;
		case 7:
			override_later("pid_file", "");
			break;
		default:
			usage(argv[0]);
			return 2;
		}
	}
	if (optind < argc) {
		fprintf(stderr, "unexpected argument '%s'\n", argv[optind]);
		usage(argv[0]);
		return 2;
	}

	/* Configuration file first, then the command line wins. */
	if (stat(config_path.c_str(), &sb) == 0) {
		std::string err;
		std::vector<std::string> warns;
		if (!load_config(config_path, cfg, err, warns)) {
			fprintf(stderr, "%s\n", err.c_str());
			return 2;
		}
		for (const auto &w : warns)
			fprintf(stderr, "warning: %s\n", w.c_str());
	} else if (config_path != DEFAULT_CONFIG) {
		fprintf(stderr, "cannot read %s\n", config_path.c_str());
		return 2;
	} else {
		fprintf(stderr,
		    "note: %s not found, using built-in defaults\n",
		    DEFAULT_CONFIG);
	}

	for (const auto &kv : sets) {
		std::string err;
		if (!cfg.apply_setting(kv.first, kv.second, err)) {
			fprintf(stderr, "%s\n", err.c_str());
			return 2;
		}
	}
	if (want_foreground == 1)
		cfg.daemonize = false;
	else if (want_foreground == 0)
		cfg.daemonize = true;
	if (mode == Mode::Replay) {
		cfg.dry_run = true;	/* analysing a file must not touch the WAN */
		printf("note: --read implies --dry-run\n");
	}

	if (mode == Mode::Status)
		return do_status(cfg);
	if (mode == Mode::Check)
		return do_check(cfg);

	bool needs_root = mode == Mode::Test || mode == Mode::Daemon;
	if (needs_root && !cfg.dry_run && geteuid() != 0) {
		fprintf(stderr,
		    "wan6mon must run as root: it opens /dev/bpf* and runs "
		    "configctl\n(use --dry-run to try it without privileges)\n");
		return 4;
	}

	if (mode == Mode::Replay)
		return do_replay(cfg);
	if (mode == Mode::Test)
		return do_test_recovery(cfg);

	/* daemon */
	if (cfg.daemonize) {
		std::string err;
		if (become_daemon(err) != 0) {
			fprintf(stderr, "%s\n", err.c_str());
			return 1;
		}
	}
	log_init("wan6mon", !cfg.daemonize, cfg.debug, cfg.facility,
	    cfg.log_file);
	install_signals();
	Monitor mon(cfg);
	int rc = mon.run();
	log_close();
	return rc;
}
