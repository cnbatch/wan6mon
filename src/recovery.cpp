/* recovery.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "recovery.h"
#include "clock.h"
#include "log.h"
#include "strutil.h"

#include <cstdio>

namespace wm {

Recovery::Recovery(const Config &cfg, HealthyFn healthy, NotifyFn notify)
    : cfg_(cfg), healthy_(std::move(healthy)), notify_(std::move(notify))
{
}

const char *
Recovery::outcome_name(Outcome o)
{
	switch (o) {
	case Outcome::Running: return "running";
	case Outcome::Success: return "success";
	case Outcome::Failed: return "failed";
	}
	return "?";
}

std::string
Recovery::state_name() const
{
	if (!active_)
		return "idle";
	switch (st_) {
	case St::WaitIface: return "wait-iface";
	case St::Capture: return pending_trigger_ || !queue_.empty() ||
	    cmd_.running() ? "reconfigure" : "capture";
	case St::Verify: return "verify";
	}
	return "?";
}

void
Recovery::begin(const std::string &reason, const std::string &wan, double now)
{
	active_ = true;
	replay_pass_ = 0;
	st_ = St::WaitIface;
	replay_ = !cfg_.replay_file.empty();
	wan_ = wan;
	reason_ = reason;
	assignment_.clear();
	capture_err_.clear();
	assignment_pending_ = false;
	pending_trigger_ = false;
	pending_why_.clear();
	txns_.clear();
	queue_.clear();
	stats_ = RecoveryStats();
	stats_.started = now;
	stats_.reason = reason;
	t_start_ = now;
	t_round_start_ = now;
	t_last_client_ = now;
	t_assignment_ = 0;
	t_wait_iface_ = now;
	t_next_cmd_ = 0;
	t_last_check_ = 0;
	t_last_cap_err_log_ = 0;

	LOGI("recovery started (reason: %s, wan=%s, filter='%s')",
	    reason.c_str(), wan_.c_str(), cfg_.pcap_filter.c_str());
	if (notify_)
		notify_("RECOVERY_START", { { "REASON", reason },
			{ "WAN", wan_ } });

	if (replay_) {
		std::string err;
		if (cap_.open_file(cfg_.replay_file, err)) {
			LOGI("replaying %s (link-type %s)",
			    cfg_.replay_file.c_str(),
			    dlt_name(cap_.datalink()).c_str());
			st_ = St::Capture;
		} else {
			LOGE("%s - giving up on this capture", err.c_str());
		}
		return;
	}

	if (!wan_.empty())
		(void)open_capture(now, wan_);
}

void
Recovery::cancel()
{
	if (!active_ && !cmd_.busy())
		return;
	if (cmd_.running())
		/* configctl cannot be aborted safely; just stop watching. */
		LOGI("recovery cancelled while a command is running");
	cap_.save_end();
	cap_.close();
	active_ = false;
}

void
Recovery::pump_background(double now, bool proc_ready)
{
	cmd_.tick();
	if (cmd_pending_ || cmd_.busy() || proc_ready) {
		cmd_.pump([](const std::string &line) {
			LOGD("configctl: %s", line.c_str());
		});
		if (cmd_.result().exited && cmd_.fd() < 0) {
			const AsyncProc::Result r = cmd_.result();
			LOGI("%s finished in %.1fs (exit=%d%s%s) after the "
			    "recovery episode ended", cmd_.label().c_str(),
			    r.elapsed, r.exit_code,
			    r.timed_out ? ", timed out" : "",
			    r.term_signal ? ", signalled" : "");
			cmd_pending_ = false;
			cmd_.reset();
		}
	}
	(void)now;
}

/* --- capture ------------------------------------------------------------- */

bool
Recovery::open_capture(double now, const std::string &wan)
{
	std::string err;
	if (!cap_.open_live(wan, cfg_.pcap_filter, err)) {
		capture_err_ = err;
		/* A wrong filter or a missing /dev/bpf fails forever: do not
		 * turn that into a log flood. */
		if (now - t_last_cap_err_log_ >= 5.0) {
			t_last_cap_err_log_ = now;
			LOGD("capture on %s not ready: %s", wan.c_str(),
			    err.c_str());
		}
		return false;
	}
	capture_err_.clear();
	LOGI("listening on %s (link-type %s, filter '%s')", wan.c_str(),
	    dlt_name(cap_.datalink()).c_str(), cfg_.pcap_filter.c_str());
	if (!cfg_.pcap_save_dir.empty()) {
		if (cap_.save_begin(cfg_.pcap_save_dir, cfg_.pcap_save_prefix,
			err))
			LOGI("saving packets of this episode to %s",
			    cap_.save_path().c_str());
		else
			LOGW("cannot save capture: %s", err.c_str());
	}
	st_ = St::Capture;
	t_round_start_ = now;	/* give this round its full budget */
	t_last_client_ = now;
	return true;
}

/* --- DHCPv6 transaction bookkeeping -------------------------------------- */

void
Recovery::note_packet(double now, const UdpPacket &up, const Dhcp6Msg &m)
{
	stats_.pkts++;
	if (!m.parsed) {
		LOGD("non-DHCPv6 packet: %s:%u -> %s:%u (%zu payload bytes)",
		    up.src.c_str(), up.sport, up.dst.c_str(), up.dport,
		    up.plen);
		return;
	}

	bool from_client = m.from_client || up.dport == 547;
	Txn &tx = txns_[m.xid];
	if (tx.first == 0)
		tx.xid = m.xid;
	tx.first = tx.first == 0 ? now : tx.first;

	if (from_client) {
		stats_.client_pkts++;
		t_last_client_ = now;
		tx.client_msgs++;
		tx.last_client = now;
		if (m.has_ia_pd)
			tx.wants_pd = true;
		if (m.has_ia_na)
			tx.wants_na = true;
		LOGD("client %s | %s -> %s", m.summary().c_str(),
		    up.src.c_str(), up.dst.c_str());
		return;
	}

	stats_.server_pkts++;
	tx.server_msgs++;
	tx.responded = true;
	tx.last_server = now;
	if (m.msg_type == D6_ADVERTISE)
		stats_.advertises++;
	else if (m.msg_type == D6_REPLY)
		stats_.replies++;

	std::vector<std::string> usable;
	for (const auto &ia : m.ias) {
		for (const auto &p : ia.prefixes) {
			if (!p.usable())
				continue;
			tx.pd_ok = true;
			tx.prefix = format("%s/%u", p.prefix.c_str(), p.plen);
			usable.push_back("prefix " + tx.prefix);
		}
		for (const auto &a : ia.addrs) {
			if (!a.usable())
				continue;
			tx.na_ok = true;
			usable.push_back("address " + a.addr);
		}
	}
	LOGD("server %s | %s -> %s", m.summary().c_str(), up.src.c_str(),
	    up.dst.c_str());

	if (m.assignment()) {
		stats_.assignments++;
		assignment_ = str_join(usable, ", ");
		if (assignment_.empty())
			assignment_ = m.summary();
		t_assignment_ = now;
		assignment_pending_ = true;
		LOGI("DHCPv6 server answered with an assignment: %s "
		    "(%s xid=%06x, round %d) - no further reconfigure needed",
		    assignment_.c_str(), m.msg_name.c_str(), m.xid,
		    stats_.rounds);
		if (notify_)
			notify_("DHCPV6_ASSIGNMENT", { { "WAN", wan_ },
				{ "DETAIL", assignment_ } });
	}
	purge_txns(now);
}

void
Recovery::purge_txns(double now)
{
	for (auto it = txns_.begin(); it != txns_.end();) {
		double last = it->second.last_client > it->second.last_server
		    ? it->second.last_client : it->second.last_server;
		if (last > 0 && now - last > 180.0)
			it = txns_.erase(it);
		else
			++it;
	}
	while (txns_.size() > 128)
		txns_.erase(txns_.begin());
}

/* Looks for a transaction that asked for a prefix and never got an answer.
 * This is the "5 packets without response" rule from the manual procedure.
 * Solicits that only ask for IA_NA are ignored on purpose: ISPs that hand out
 * a prefix only answer IA_PD requests, so counting those would reconfigure
 * the WAN interface forever. */
const Recovery::Txn *
Recovery::find_stalled_txn() const
{
	const Txn *best = nullptr;
	for (const auto &kv : txns_) {
		const Txn &t = kv.second;
		if (!t.wants_pd || t.responded)
			continue;
		if (t.client_msgs < cfg_.max_solicits_no_response)
			continue;
		if (best == nullptr || t.client_msgs > best->client_msgs)
			best = &t;
	}
	return best;
}

/* --- commands ------------------------------------------------------------ */

bool
Recovery::run_command(double now, const std::string &why)
{
	int round = stats_.rounds + 1;
	if (queue_.empty())
		queue_ = cfg_.cmds_for_round(round);
	if (queue_.empty()) {
		LOGI("no reconfigure command configured; round %d is a no-op "
		    "(reason: %s)", round, why.c_str());
		stats_.rounds = round;
		queue_.clear();
		t_round_start_ = now;
		t_last_client_ = now;
		txns_.clear();
		return true;
	}

	std::string c = queue_.front();
	queue_.erase(queue_.begin());

	if (stats_.last_trigger != why)
		stats_.last_trigger = why;
	LOGW("WAN has no working IPv6: %s -> running: %s (round %d)",
	    why.c_str(), c.c_str(), round);

	if (cfg_.dry_run) {
		LOGI("DRY-RUN: not executing '%s'", c.c_str());
		stats_.rounds = round;
		t_round_start_ = now;
		t_last_client_ = now;
		txns_.clear();
		return true;
	}

	std::string err;
	std::vector<std::string> env = {
		format("WAN6MON_EVENT=%s", round == 1 ? "RECONFIGURE"
		    : "RECONFIGURE_RETRY"),
		format("WAN6MON_WAN=%s", wan_.c_str()),
		format("WAN6MON_ROUND=%d", round),
		format("WAN6MON_REASON=%s", why.c_str()),
		format("WAN6MON_CAPTURE=%s", cap_.save_path().c_str()),
	};
	if (!cmd_.start(c, env, cfg_.configctl_timeout, "configctl", err)) {
		LOGE("cannot run '%s': %s", c.c_str(), err.c_str());
		/* Retry later instead of spinning. */
		t_next_cmd_ = now + (cfg_.round_gap > 0 ? cfg_.round_gap : 5);
		return false;
	}
	cmd_pending_ = true;
	stats_.rounds = round;
	return true;
}

void
Recovery::command_done(double now)
{
	const AsyncProc::Result r = cmd_.result();
	const std::string label = cmd_.label();
	cmd_pending_ = false;
	LOGI("%s finished in %.1fs (exit=%d%s%s) - waiting for DHCPv6 traffic",
	    label.c_str(), r.elapsed, r.exit_code,
	    r.timed_out ? ", timed out" : "",
	    r.term_signal ? ", signalled" : "");
	cmd_.reset();
	t_round_start_ = now;
	t_last_client_ = now;
	txns_.clear();		/* a fresh dhclient6 run uses new xids */

	if (!queue_.empty()) {
		std::string c = queue_.front();
		queue_.erase(queue_.begin());
		std::string err;
		std::vector<std::string> env = {
			format("WAN6MON_WAN=%s", wan_.c_str()),
			format("WAN6MON_EVENT=RECONFIGURE_STEP"),
		};
		LOGI("running next command of this round: %s", c.c_str());
		if (!cmd_.start(c, env, cfg_.configctl_timeout, "configctl",
		    err))
			LOGE("cannot run '%s': %s", c.c_str(), err.c_str());
		else
			cmd_pending_ = true;
		return;
	}
	if (pending_trigger_ && st_ == St::Capture) {
		std::string why = pending_why_;
		pending_trigger_ = false;
		pending_why_.clear();
		run_command(now, why);
	}
}

/* --- main loop ----------------------------------------------------------- */

Recovery::Outcome
Recovery::step(double now, bool pcap_ready, bool proc_ready,
    const IfState *wan)
{
	if (!active_)
		return Outcome::Failed;
	stats_.duration = now - t_start_;

	/* --- child command (configctl) ----------------------------------- */
	cmd_.tick();
	if (cmd_pending_ || cmd_.busy() || proc_ready) {
		cmd_.pump([](const std::string &line) {
			LOGD("configctl: %s", line.c_str());
		});
		if (cmd_pending_ && cmd_.result().exited && cmd_.fd() < 0)
			command_done(now);
	}

	/* --- the capture device (pppoe0 comes and goes with the session) -- */
	if (st_ == St::WaitIface) {
		if (replay_) {
			finish(Outcome::Failed, "cannot read the replay file",
			    now);
			return Outcome::Failed;
		}
		bool present = wan != nullptr && wan->exists && wan->up;
		if (now - t_wait_iface_ > (double)cfg_.iface_wait_timeout) {
			std::string why = present
			    ? format("cannot listen on %s for %ds: %s",
				wan_.c_str(), cfg_.iface_wait_timeout,
				capture_err_.empty() ? "unknown reason"
						    : capture_err_.c_str())
			    : format("WAN interface %s did not come back within %ds",
				wan_.c_str(), cfg_.iface_wait_timeout);
			finish(Outcome::Failed, why, now);
			return Outcome::Failed;
		}
		if (!present || cap_.is_open() || !open_capture(now, wan_))
			return Outcome::Running;
		t_wait_iface_ = now;
	}

	/* Drain whatever the kernel (or the replay file) has for us. */
	if (cap_.is_open() && (pcap_ready || cap_.is_file())) {
		for (int i = 0; i < 1000; i++) {
			Dhcp6Msg m;
			UdpPacket up;
			struct timeval ts;
			std::string err;
			Capture::Read rr = cap_.read(m, up, ts, err);
			if (rr == Capture::Read::Packet) {
				note_packet(now, up, m);
				continue;
			}
			if (rr == Capture::Read::Idle)
				break;
			if (rr == Capture::Read::Eof) {
				if (cfg_.replay_loop) {
					replay_pass_++;
					LOGD("replay pass %d done, rewinding",
					    replay_pass_);
					std::string e2;
					if (!cap_.open_file(cfg_.replay_file,
					    e2)) {
						finish(Outcome::Failed,
						    "cannot rewind the replay file",
						    now);
						return Outcome::Failed;
					}
					break;
				}
				LOGI("replay file reached its end");
				bool ok = stats_.assignments > 0;
				finish(ok ? Outcome::Success : Outcome::Failed,
				    ok ? "replay ended after an assignment"
				       : "replay ended without an assignment",
				    now);
				return ok ? Outcome::Success : Outcome::Failed;
			}
			if (rr == Capture::Read::Dead) {
				LOGW("capture stopped: %s - this is where the "
				    "manual procedure re-runs tcpdump",
				    err.c_str());
				cap_.save_end();
				cap_.close();
				st_ = St::WaitIface;
				t_wait_iface_ = now;
				queue_.clear();
			} else {
				LOGD("pcap read error: %s", err.c_str());
			}
			break;
		}
		if (st_ == St::WaitIface)
			return Outcome::Running;
	}

	/* Health is the ground truth: the moment IPv6 works we are done.
	 * (During a replay we have no real IPv6, so an observed assignment
	 * counts as healthy.) */
	if (now - t_last_check_ >= 1.0 || replay_) {
		t_last_check_ = now;
		cap_.poll_stats();
		stats_.drops = cap_.drops();
		std::string why;
		bool ok = replay_ ? (stats_.assignments > 0)
		    : (healthy_ ? healthy_(why) : false);
		if (ok) {
			finish(Outcome::Success,
			    replay_ ? "assignment observed in capture"
				    : "WAN IPv6 is back", now);
			return Outcome::Success;
		}
		if (st_ == St::Verify && now - t_assignment_ >
		    (double)cfg_.verify_timeout) {
			LOGW("the server assigned %s but no usable IPv6 "
			    "address appeared within %ds",
			    assignment_.c_str(), cfg_.verify_timeout);
			assignment_pending_ = false;
			st_ = St::Capture;
		}
	}
	if (assignment_pending_ && st_ == St::Capture)
		st_ = St::Verify;

	/* Fire a queued reconfigure once its short pause has passed. */
	if (pending_trigger_ && !cmd_.running() && !cmd_pending_ &&
	    now >= t_next_cmd_) {
		std::string why = pending_why_;
		pending_trigger_ = false;
		pending_why_.clear();
		run_command(now, why);
	}

	/* Give up criteria. */
	if (cfg_.max_rounds > 0 && stats_.rounds >= cfg_.max_rounds &&
	    !cmd_.running() && !pending_trigger_) {
		finish(Outcome::Failed,
		    format("reached max_rounds (%d)", cfg_.max_rounds), now);
		return Outcome::Failed;
	}
	if (now - t_start_ > (double)cfg_.recovery_timeout) {
		finish(Outcome::Failed,
		    format("no IPv6 after %ds of recovery",
			cfg_.recovery_timeout), now);
		return Outcome::Failed;
	}

	/* Retry triggers: the "5 packets, no response" rule first, then the
	 * "dhclient6 stopped talking" and "this round took too long" rules. */
	if (st_ == St::Capture && !cmd_.running() && !cmd_pending_ &&
	    !pending_trigger_) {
		std::string why;
		const Txn *t = find_stalled_txn();
		if (t != nullptr)
			why = format("%d unanswered solicit packets (xid=%06x)"
			    " - the DHCPv6 server is not answering",
			    t->client_msgs, t->xid);
		else if (cfg_.no_client_traffic_timeout > 0 &&
		    now - t_last_client_ > (double)cfg_.no_client_traffic_timeout)
			why = format("no DHCPv6 client traffic for %ds - "
			    "dhclient6 looks stopped",
			    cfg_.no_client_traffic_timeout);
		else if (now - t_round_start_ > (double)cfg_.round_timeout)
			why = format("no usable REPLY within %ds",
			    cfg_.round_timeout);
		if (!why.empty()) {
			pending_trigger_ = true;
			pending_why_ = why;
			stats_.last_trigger = why;
			t_next_cmd_ = now + (cfg_.round_gap > 0 ?
			    (double)cfg_.round_gap : 0.0);
			LOGI("will reconfigure the WAN in %.0fs: %s",
			    t_next_cmd_ - now, why.c_str());
		}
	}

	return Outcome::Running;
}

void
Recovery::log_counters(const char *tag) const
{
	LOGI("%s: rounds=%d packets=%llu client=%llu server=%llu "
	    "advertise=%llu reply=%llu assignment=%llu drops=%llu", tag,
	    stats_.rounds, (unsigned long long)stats_.pkts,
	    (unsigned long long)stats_.client_pkts,
	    (unsigned long long)stats_.server_pkts,
	    (unsigned long long)stats_.advertises,
	    (unsigned long long)stats_.replies,
	    (unsigned long long)stats_.assignments,
	    (unsigned long long)stats_.drops);
}

void
Recovery::finish(Outcome o, const std::string &why, double now)
{
	if (!active_)
		return;
	stats_.duration = now - stats_.started;
	stats_.drops = cap_.drops();
	log_counters(o == Outcome::Success ? "recovery finished"
					   : "recovery aborted");
	if (!assignment_.empty())
		LOGI("assignment seen: %s", assignment_.c_str());
	if (o == Outcome::Success) {
		LOGI("recovery %s in %.0fs: %s", outcome_name(o),
		    stats_.duration, why.c_str());
		if (notify_)
			notify_("RECOVERY_OK", { { "REASON", reason_ },
				{ "DETAIL", assignment_ },
				{ "ROUNDS", std::to_string(stats_.rounds) } });
	} else {
		LOGW("recovery %s after %.0fs: %s", outcome_name(o),
		    stats_.duration, why.c_str());
		if (notify_)
			notify_("RECOVERY_FAIL", { { "REASON", reason_ },
				{ "DETAIL", why },
				{ "ROUNDS", std::to_string(stats_.rounds) } });
	}
	cap_.save_end();
	if (!cfg_.pcap_save_dir.empty() && !cap_.save_path().empty()) {
		Capture::prune(cfg_.pcap_save_dir, cfg_.pcap_save_prefix,
		    cfg_.pcap_save_keep);
		LOGI("captured packets kept in %s", cap_.save_path().c_str());
	}
	cap_.close();
	if (cmd_.running()) {
		LOGI("configctl is still running - letting it finish in the "
		    "background rather than killing it mid-reconfigure");
	} else if (cmd_.busy()) {
		cmd_.reset();
	}
	txns_.clear();
	queue_.clear();
	pending_trigger_ = false;
	active_ = false;
}

double
Recovery::next_deadline(double now) const
{
	if (!active_)
		return 0;
	std::vector<double> c;
	auto add = [&c](double v) { if (v > 0) c.push_back(v); };
	add(t_start_ + (double)cfg_.recovery_timeout);
	add(t_last_check_ + 1.0);
	if (st_ == St::WaitIface)
		add(t_wait_iface_ + 2.0);
	if (pending_trigger_)
		add(t_next_cmd_);
	if (st_ == St::Capture && !assignment_pending_) {
		add(t_round_start_ + (double)cfg_.round_timeout);
		if (cfg_.no_client_traffic_timeout > 0)
			add(t_last_client_ +
			    (double)cfg_.no_client_traffic_timeout);
	}
	if (st_ == St::Verify)
		add(t_assignment_ + (double)cfg_.verify_timeout);
	add(cmd_.deadline(now));
	double best = 0;
	for (double v : c)
		if (best == 0 || v < best)
			best = v;
	return best;
}

} /* namespace wm */
