/* config.h - configuration for wan6mon
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <string>
#include <vector>

namespace wm {

enum class V6Scope { Wan, Lan, Any };

struct Config {
	/* ---- interfaces -------------------------------------------------- */
	std::string wan_interface = "auto";	/* "auto" = IPv4 default-route if */
	V6Scope v6_scope = V6Scope::Any;	/* where a global IPv6 must exist */
	std::vector<std::string> lan_interfaces;	/* used with v6_scope = lan */
	std::vector<std::string> ignore_interfaces = { "lo0" };
	std::vector<std::string> ignore_prefixes = {
		"lo", "pflog", "pfsync", "epair", "enc", "faith", "ipfw",
		"gif", "stgif", "stf", "gre", "ng", "ovpne", "qif", "tap"
	};

	/* ---- health ------------------------------------------------------ */
	bool require_global_v6 = true;
	bool require_v4_default_route = true;
	bool require_v6_default_route = false;
	bool ignore_deprecated_v6 = false;
	bool recover_on_ipv4_change = false;
	int v6_check_interval = 10;		/* seconds between health checks */
	int v6_stability_seconds = 15;		/* unhealthy time before acting */
	int post_change_grace = 30;		/* wait after a WAN (re)connect */

	/* ---- recovery ---------------------------------------------------- */
	std::vector<std::string> reconfigure_cmds = {
		"configctl interface reconfigure wan"
	};
	std::vector<std::string> retry_cmds;	/* default: same as above */
	int configctl_timeout = 180;		/* kill configctl after this */
	std::string pcap_filter = "udp port 546 or udp port 547";
	int max_solicits_no_response = 5;	/* the "5 packets" rule */
	int no_client_traffic_timeout = 45;	/* dhclient6 looks dead */
	int round_timeout = 75;			/* per reconfigure attempt */
	int recovery_timeout = 900;		/* whole recovery episode */
	int max_rounds = 0;			/* 0 = unlimited */
	int verify_timeout = 90;		/* wait for addr after REPLY */
	int iface_wait_timeout = 180;		/* wait for WAN to come back */
	int round_gap = 3;			/* pause before a reconfigure */

	/* ---- backoff / daemon -------------------------------------------- */
	int cycle_backoff_start = 30;
	int cycle_backoff_max = 600;
	bool daemonize = false;
	std::string pid_file = "/var/run/wan6mon.pid";
	std::string state_file = "/var/db/wan6mon/state";
	std::string notify_command;		/* /bin/sh -c, see README */

	/* ---- capture files (troubleshooting) ----------------------------- */
	std::string pcap_save_dir;		/* empty = disabled */
	std::string pcap_save_prefix = "wan6mon";
	int pcap_save_keep = 16;

	/* ---- runtime (CLI only) ------------------------------------------ */
	bool dry_run = false;
	bool debug = false;
	bool replay_loop = true;
	double replay_pace = 10.0;	/* synthetic seconds per replay pass */
	std::string log_file;
	std::string facility = "daemon";
	std::string replay_file;		/* analyse a .pcap instead of live */

	const std::vector<std::string> &cmds_for_round(int round) const;
	std::string describe() const;		/* human readable summary */

	/* Applies "key = value" overrides (--set). Returns false on unknown
	 * key or bad value; `err` receives a message. */
	bool apply_setting(const std::string &key, const std::string &value,
	    std::string &err);
};

/* Parses `path` (key = value, '#' comments). Missing file is not an error. */
bool load_config(const std::string &path, Config &cfg, std::string &err,
    std::vector<std::string> &warnings);

} /* namespace wm */
