/* monitor.h - the resident supervisor: watch WAN IPv6, then recover
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include "asyncproc.h"
#include "config.h"
#include "netinfo.h"
#include "recovery.h"

#include <string>
#include <vector>

namespace wm {

struct Health {
	bool ok = true;
	std::string reason;
	std::string wan;
	std::string wan_v4;
	bool wan_present = false, wan_up = false, wan_running = false;
	std::string v6_route;		/* "via fe80::1 on pppoe0" or empty */
	std::vector<std::string> v6_addrs;	/* "if=addr/len" */
	std::string scope_desc;
	std::string text() const;
};

/* Which interface is the WAN: the configured one, or the interface carrying
 * the IPv4 default route (pppoe0 on a typical OPNsense DSL setup). */
std::string resolve_wan(const Config &cfg, const Snapshot &snap);
Health evaluate_health(const Config &cfg, const Snapshot &snap);

class Monitor {
public:
	explicit Monitor(Config cfg);
	~Monitor();

	int run();
	/* Async-signal-safe wakeup: only writes to the self-pipe. */
	void wake();
	void request_stop() { stop_ = true; wake(); }
	void request_reload() { reload_ = true; wake(); }
	void request_status() { status_ = true; wake(); }
	void request_force() { force_ = true; wake(); }
	void drain_signals();

	std::string status_text();
	static Monitor *self();
	const Config &config() const { return cfg_; }

private:
	void init_dirs();
	bool write_pidfile(std::string &err);
	void remove_pidfile();
	void write_state_file(const std::string &state, const std::string &why);
	void read_prev_state();
	void notify(const std::string &event,
	    const std::vector<std::string> &env);
	void pump_notify();

	std::string state_text(double now) const;
	double next_deadline(double now) const;
	void on_snapshot(double now);
	void start_recovery(const std::string &reason, double now);
	void recovery_done(Recovery::Outcome o, double now);
	bool recovery_allowed(double now) const;
	std::string v6_addrs_joined() const;

	Config cfg_;
	Snapshot snap_;
	Recovery rec_;
	AsyncProc notify_;
	Health last_healthy_;

	std::string wan_;
	std::string prev_v4_;
	bool prev_carrier_ = false;
	std::string prev_scope_desc_;

	double started_ = 0, next_snap_ = 0;
	double unhealthy_since_ = 0;
	double grace_until_ = 0;
	double backoff_until_ = 0;
	double backoff_ = 0;
	double last_status_log_ = 0;
	uint64_t recoveries_ = 0, ok_recoveries_ = 0;

	bool stop_ = false, reload_ = false, status_ = false, force_ = false;
	bool have_snap_ = false;
	int spipe_[2] = { -1, -1 };
	std::string pid_path_;
};

} /* namespace wm */
