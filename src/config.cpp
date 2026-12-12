/* config.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "config.h"
#include "strutil.h"

#include <cstdlib>
#include <fstream>
#include <sstream>

namespace wm {

static const char *
scope_name(V6Scope s)
{
	switch (s) {
	case V6Scope::Wan: return "wan";
	case V6Scope::Lan: return "lan";
	case V6Scope::Any: return "any";
	}
	return "any";
}

const std::vector<std::string> &
Config::cmds_for_round(int round) const
{
	if (round > 1 && !retry_cmds.empty())
		return retry_cmds;
	return reconfigure_cmds;
}

/* --- helpers used by apply_setting --------------------------------------- */

static bool
set_int(const std::string &key, const std::string &val, int &dst, int lo,
    int hi, std::string &err)
{
	bool ok = false;
	long v = parse_long(val, &ok);
	if (!ok || v < lo || v > hi) {
		err = format("'%s': '%s' is not an integer in [%d,%d]",
		    key.c_str(), val.c_str(), lo, hi);
		return false;
	}
	dst = (int)v;
	return true;
}

static bool
set_bool(const std::string &key, const std::string &val, bool &dst,
    std::string &err)
{
	bool ok = false;
	bool v = parse_bool(val, &ok);
	if (!ok) {
		err = format("'%s': '%s' is not a boolean (true/false)",
		    key.c_str(), val.c_str());
		return false;
	}
	dst = v;
	return true;
}

/* "none" and "" both mean "disabled" for the optional string settings. */
static std::string
opt_str(const std::string &val)
{
	if (val.empty() || to_lower(val) == "none")
		return std::string();
	return val;
}

bool
Config::apply_setting(const std::string &key_in, const std::string &val_in,
    std::string &err)
{
	const std::string key = to_lower(trim(key_in));
	const std::string val = trim(val_in);

	if (key == "wan_interface") {
		wan_interface = val.empty() ? "auto" : val;
	} else if (key == "lan_interfaces") {
		lan_interfaces = split_commas(val);
	} else if (key == "ignore_interfaces") {
		ignore_interfaces = split_commas(val);
	} else if (key == "ignore_prefixes") {
		ignore_prefixes = split_commas(val);
	} else if (key == "v6_scope") {
		std::string v = to_lower(val);
		if (v == "wan")
			v6_scope = V6Scope::Wan;
		else if (v == "lan")
			v6_scope = V6Scope::Lan;
		else if (v == "any")
			v6_scope = V6Scope::Any;
		else {
			err = "'v6_scope': use wan, lan or any";
			return false;
		}
	} else if (key == "require_global_v6") {
		return set_bool(key, val, require_global_v6, err);
	} else if (key == "require_v4_default_route") {
		return set_bool(key, val, require_v4_default_route, err);
	} else if (key == "require_v6_default_route") {
		return set_bool(key, val, require_v6_default_route, err);
	} else if (key == "ignore_deprecated_v6") {
		return set_bool(key, val, ignore_deprecated_v6, err);
	} else if (key == "recover_on_ipv4_change") {
		return set_bool(key, val, recover_on_ipv4_change, err);
	} else if (key == "v6_check_interval") {
		return set_int(key, val, v6_check_interval, 1, 86400, err);
	} else if (key == "v6_stability_seconds") {
		return set_int(key, val, v6_stability_seconds, 0, 3600, err);
	} else if (key == "post_change_grace") {
		return set_int(key, val, post_change_grace, 0, 3600, err);
	} else if (key == "reconfigure_cmd") {
		if (val.empty() || to_lower(val) == "none")
			reconfigure_cmds.clear();
		else
			reconfigure_cmds = split_cmds(val);
	} else if (key == "retry_cmd") {
		if (val.empty() || to_lower(val) == "none")
			retry_cmds.clear();
		else
			retry_cmds = split_cmds(val);
	} else if (key == "configctl_timeout") {
		return set_int(key, val, configctl_timeout, 5, 3600, err);
	} else if (key == "pcap_filter") {
		pcap_filter = val;
	} else if (key == "max_solicits_no_response") {
		return set_int(key, val, max_solicits_no_response, 1, 1000,
		    err);
	} else if (key == "no_client_traffic_timeout") {
		return set_int(key, val, no_client_traffic_timeout, 0, 3600,
		    err);
	} else if (key == "round_timeout") {
		return set_int(key, val, round_timeout, 5, 3600, err);
	} else if (key == "recovery_timeout") {
		return set_int(key, val, recovery_timeout, 10, 86400, err);
	} else if (key == "max_rounds") {
		return set_int(key, val, max_rounds, 0, 100000, err);
	} else if (key == "verify_timeout") {
		return set_int(key, val, verify_timeout, 5, 3600, err);
	} else if (key == "iface_wait_timeout") {
		return set_int(key, val, iface_wait_timeout, 5, 3600, err);
	} else if (key == "round_gap") {
		return set_int(key, val, round_gap, 0, 600, err);
	} else if (key == "cycle_backoff_start") {
		return set_int(key, val, cycle_backoff_start, 0, 86400, err);
	} else if (key == "cycle_backoff_max") {
		return set_int(key, val, cycle_backoff_max, 0, 86400, err);
	} else if (key == "daemonize") {
		return set_bool(key, val, daemonize, err);
	} else if (key == "pid_file") {
		pid_file = val;
	} else if (key == "state_file") {
		state_file = opt_str(val);
	} else if (key == "notify_command") {
		notify_command = opt_str(val);
	} else if (key == "pcap_save_dir") {
		pcap_save_dir = opt_str(val);
	} else if (key == "pcap_save_prefix") {
		pcap_save_prefix = val;
	} else if (key == "pcap_save_keep") {
		return set_int(key, val, pcap_save_keep, 1, 10000, err);
	} else if (key == "dry_run") {
		return set_bool(key, val, dry_run, err);
	} else if (key == "replay_loop") {
		return set_bool(key, val, replay_loop, err);
	} else if (key == "replay_pace") {
		char *end = nullptr;
		double v = std::strtod(val.c_str(), &end);
		if (end == val.c_str() || *end != '\0' || v < 0.1 || v > 3600) {
			err = "'replay_pace': use a number of seconds";
			return false;
		}
		replay_pace = v;
	} else if (key == "debug") {
		return set_bool(key, val, debug, err);
	} else if (key == "log_file") {
		log_file = opt_str(val);
	} else if (key == "facility") {
		facility = val;
	} else {
		err = format("unknown setting '%s'", key.c_str());
		return false;
	}
	return true;
}

bool
load_config(const std::string &path, Config &cfg, std::string &err,
    std::vector<std::string> &warnings)
{
	std::ifstream in(path);
	if (!in.is_open()) {
		err = format("cannot open %s: %s", path.c_str(),
		    strerror(errno));
		return false;
	}
	std::string line;
	int ln = 0;
	while (std::getline(in, line)) {
		ln++;
		std::string s = trim(strip_comment(line));
		if (s.empty())
			continue;
		size_t eq = s.find('=');
		if (eq == std::string::npos) {
			warnings.push_back(format("%s:%d: ignoring '%s' (no '=')",
			    path.c_str(), ln, s.c_str()));
			continue;
		}
		std::string key = trim(s.substr(0, eq));
		std::string val = trim(s.substr(eq + 1));
		std::string e;
		if (!cfg.apply_setting(key, val, e)) {
			err = format("%s:%d: %s", path.c_str(), ln, e.c_str());
			return false;
		}
	}
	return true;
}

std::string
Config::describe() const
{
	std::ostringstream os;
	os << "wan=" << wan_interface
	   << " v6_scope=" << scope_name(v6_scope)
	   << " require_global_v6=" << (require_global_v6 ? "yes" : "no")
	   << " require_v6_route=" << (require_v6_default_route ? "yes" : "no")
	   << " check=" << v6_check_interval << "s"
	   << " unstable_for=" << v6_stability_seconds << "s"
	   << " grace=" << post_change_grace << "s"
	   << " max_solicits=" << max_solicits_no_response
	   << " round=" << round_timeout << "s"
	   << " recovery=" << recovery_timeout << "s"
	   << " max_rounds=" << (max_rounds ? std::to_string(max_rounds)
					   : std::string("unlimited"))
	   << " backoff=" << cycle_backoff_start << "s.."
	   << cycle_backoff_max << "s"
	   << " cmds=[" << str_join(reconfigure_cmds, " | ") << "]";
	return os.str();
}

} /* namespace wm */
