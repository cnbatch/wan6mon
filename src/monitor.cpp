/* monitor.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "monitor.h"
#include "clock.h"
#include "log.h"
#include "strutil.h"

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef WAN6MON_VERSION
#define WAN6MON_VERSION "0.0.0"
#endif

namespace wm {

static Monitor *g_self = nullptr;

Monitor *
Monitor::self()
{
	return g_self;
}

Monitor::Monitor(Config cfg) : cfg_(std::move(cfg)), rec_(cfg_, nullptr, nullptr)
{
	spipe_[0] = spipe_[1] = -1;
}

Monitor::~Monitor()
{
	rec_.cancel();
	if (spipe_[0] >= 0)
		close(spipe_[0]);
	if (spipe_[1] >= 0)
		close(spipe_[1]);
	remove_pidfile();
}

/* --- health -------------------------------------------------------------- */

static bool
ignored_iface(const Config &cfg, const std::string &name)
{
	for (const auto &n : cfg.ignore_interfaces)
		if (n == name)
			return true;
	for (const auto &p : cfg.ignore_prefixes)
		if (starts_with(name, p))
			return true;
	return false;
}

std::string
resolve_wan(const Config &cfg, const Snapshot &snap)
{
	if (cfg.wan_interface != "auto" && !cfg.wan_interface.empty())
		return cfg.wan_interface;
	std::string gw;
	std::string ifname = snap.default_route_iface(AF_INET, &gw);
	if (ifname.empty())
		ifname = snap.default_route_iface(AF_INET6, &gw);
	return ifname;
}

Health
evaluate_health(const Config &cfg, const Snapshot &snap)
{
	Health h;
	h.wan = resolve_wan(cfg, snap);
	const IfState *wan = h.wan.empty() ? nullptr : snap.find(h.wan);
	if (wan != nullptr) {
		h.wan_present = wan->exists;
		h.wan_up = wan->up;
		h.wan_running = wan->running;
		if (!wan->v4.empty())
			h.wan_v4 = wan->v4.front();
	}

	std::vector<std::string> scope;
	if (cfg.v6_scope == V6Scope::Wan) {
		if (!h.wan.empty())
			scope.push_back(h.wan);
		h.scope_desc = "WAN " + h.wan;
	} else if (cfg.v6_scope == V6Scope::Lan) {
		scope = cfg.lan_interfaces;
		h.scope_desc = "lan_interfaces=[" + str_join(scope, " ") + "]";
	} else {
		for (const auto &kv : snap.ifs)
			if (!ignored_iface(cfg, kv.first))
				scope.push_back(kv.first);
		h.scope_desc = "any interface (except the ignored list)";
	}

	for (const auto &name : scope) {
		const IfState *st = snap.find(name);
		if (st == nullptr || !st->exists || !st->up)
			continue;
		for (const auto &a : st->v6) {
			if (!a.global || a.tentative)
				continue;
			if (a.deprecated && cfg.ignore_deprecated_v6)
				continue;
			h.v6_addrs.push_back(format("%s=%s/%u%s", name.c_str(),
			    a.addr.c_str(), a.prefixlen,
			    a.deprecated ? "+deprecated" : ""));
		}
	}

	const Route *r6 = snap.def_route(AF_INET6);
	if (r6 != nullptr) {
		std::string ri;
		for (const auto &kv : snap.ifs)
			if (kv.second.index == r6->index)
				ri = kv.first;
		h.v6_route = format("dev %s via %s", ri.c_str(),
		    r6->gw.c_str());
	}
	const Route *r4 = snap.def_route(AF_INET);
	if (cfg.require_v4_default_route && r4 == nullptr && h.ok) {
		h.ok = false;
		h.reason = "no IPv4 default route (the WAN is not up?)";
	}

	if (cfg.require_global_v6 && h.v6_addrs.empty()) {
		h.ok = false;
		if (h.reason.empty())
			h.reason = format("no global IPv6 address on %s",
			    h.scope_desc.c_str());
	}
	if (cfg.require_v6_default_route && h.v6_route.empty()) {
		h.ok = false;
		if (h.reason.empty())
			h.reason = "no usable IPv6 default route";
	}
	if (h.ok && h.reason.empty())
		h.reason = "ok";
	return h;
}

std::string
Health::text() const
{
	return format("wan=%s%s%s v4=%s v6=[%s] v6_route=%s -> %s%s%s",
	    wan.empty() ? "?" : wan.c_str(),
	    wan_present ? "" : "(missing)", wan_running ? "" : "(!carrier)",
	    wan_v4.empty() ? "-" : wan_v4.c_str(),
	    str_join(v6_addrs, " ").empty() ? "none"
					    : str_join(v6_addrs, " ").c_str(),
	    v6_route.empty() ? "none" : v6_route.c_str(),
	    ok ? "HEALTHY" : "BROKEN", ok ? "" : ": ", ok ? "" : reason.c_str());
}

/* --- filesystem helpers -------------------------------------------------- */

static void
mkdir_p(const std::string &path)
{
	if (path.empty())
		return;
	std::string cur;
	for (size_t i = 0; i < path.size(); i++) {
		cur.push_back(path[i]);
		if (path[i] != '/' || cur.size() == 1)
			continue;
		if (mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST)
			return;
	}
}

static std::string
dir_of(const std::string &path)
{
	size_t s = path.rfind('/');
	return s == std::string::npos ? std::string() : path.substr(0, s);
}

void
Monitor::init_dirs()
{
	if (!cfg_.pid_file.empty())
		mkdir_p(dir_of(cfg_.pid_file));
	if (!cfg_.state_file.empty())
		mkdir_p(dir_of(cfg_.state_file));
	if (!cfg_.pcap_save_dir.empty())
		mkdir_p(cfg_.pcap_save_dir);
}

bool
Monitor::write_pidfile(std::string &err)
{
	if (cfg_.pid_file.empty())
		return true;
	FILE *f = fopen(cfg_.pid_file.c_str(), "r");
	if (f != nullptr) {
		long pid = 0;
		if (fscanf(f, "%ld", &pid) == 1 && pid > 0 &&
		    (pid_t)pid != getpid() && kill((pid_t)pid, 0) == 0) {
			fclose(f);
			err = format("%s already holds pid %ld - another "
			    "wan6mon is running?", cfg_.pid_file.c_str(), pid);
			return false;
		}
		fclose(f);
	}
	f = fopen(cfg_.pid_file.c_str(), "w");
	if (f == nullptr) {
		err = format("cannot write %s: %s", cfg_.pid_file.c_str(),
		    strerror(errno));
		return false;
	}
	fprintf(f, "%ld\n", (long)getpid());
	fclose(f);
	pid_path_ = cfg_.pid_file;
	return true;
}

void
Monitor::remove_pidfile()
{
	if (!pid_path_.empty()) {
		unlink(pid_path_.c_str());
		pid_path_.clear();
	}
}

void
Monitor::read_prev_state()
{
	if (cfg_.state_file.empty())
		return;
	FILE *f = fopen(cfg_.state_file.c_str(), "r");
	if (f == nullptr)
		return;
	char line[512];
	std::vector<std::string> lines;
	while (fgets(line, sizeof(line), f) != nullptr)
		lines.push_back(trim(line));
	fclose(f);
	if (lines.empty())
		return;
	LOGI("previous run state: %s", str_join(lines, " | ").c_str());
	for (const auto &l : lines) {
		if (starts_with(l, "state=recovering") ||
		    starts_with(l, "state=backoff"))
			LOGW("the previous run was still recovering when it "
			    "stopped - IPv6 may still be broken");
	}
}

void
Monitor::write_state_file(const std::string &state, const std::string &why)
{
	if (cfg_.state_file.empty())
		return;
	std::string tmp = cfg_.state_file + ".tmp";
	mkdir_p(dir_of(cfg_.state_file));
	FILE *f = fopen(tmp.c_str(), "w");
	if (f == nullptr) {
		LOGD("cannot write %s: %s", tmp.c_str(), strerror(errno));
		return;
	}
	char stamp[64] = "";
	time_t t = time(nullptr);
	struct tm tm;
	localtime_r(&t, &tm);
	strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S %z", &tm);
	fprintf(f, "state=%s\n", state.c_str());
	fprintf(f, "since=%s\n", stamp);
	fprintf(f, "pid=%ld\n", (long)getpid());
	fprintf(f, "wan=%s\n", wan_.c_str());
	fprintf(f, "wan_ipv4=%s\n", last_healthy_.wan_v4.c_str());
	fprintf(f, "wan_ipv6=%s\n", v6_addrs_joined().c_str());
	fprintf(f, "ipv6_healthy=%s\n", last_healthy_.ok ? "yes" : "no");
	fprintf(f, "reason=%s\n", why.c_str());
	fprintf(f, "uptime=%.0fs\n", now_mono() - started_);
	fprintf(f, "recoveries=%llu ok=%llu\n",
	    (unsigned long long)recoveries_,
	    (unsigned long long)ok_recoveries_);
	fclose(f);
	if (rename(tmp.c_str(), cfg_.state_file.c_str()) != 0) {
		LOGD("rename(%s): %s", cfg_.state_file.c_str(),
		    strerror(errno));
		unlink(tmp.c_str());
	}
}

std::string
Monitor::v6_addrs_joined() const
{
	return str_join(last_healthy_.v6_addrs, " ");
}

/* --- notify hook --------------------------------------------------------- */

void
Monitor::notify(const std::string &event, const std::vector<std::string> &env)
{
	if (cfg_.notify_command.empty())
		return;
	/* Reap a finished hook first, so back-to-back events are not
	 * dropped just because nobody polled yet. */
	pump_notify();
	std::vector<std::string> e = {
		format("WAN6MON_EVENT=%s", event.c_str()),
		format("WAN6MON_WAN=%s", wan_.c_str()),
		format("WAN6MON_IPV4=%s", last_healthy_.wan_v4.c_str()),
		format("WAN6MON_IPV6=%s", v6_addrs_joined().c_str()),
		format("WAN6MON_HEALTHY=%s", last_healthy_.ok ? "yes" : "no"),
		format("WAN6MON_STATE=%s", state_text(now_mono()).c_str()),
	};
	for (const auto &kv : env)
		e.push_back(kv);
	if (notify_.busy()) {
		LOGD("notify command still running, dropping event %s",
		    event.c_str());
		return;
	}
	std::string err;
	if (!notify_.start(cfg_.notify_command, e, 60, "notify", err))
		LOGW("cannot run notify_command: %s", err.c_str());
}

void
Monitor::pump_notify()
{
	if (!notify_.busy())
		return;
	notify_.tick();
	notify_.pump([](const std::string &line) {
		LOGD("notify: %s", line.c_str());
	});
	if (notify_.result().exited && notify_.fd() < 0) {
		const AsyncProc::Result &r = notify_.result();
		if (r.exit_code != 0 || r.timed_out)
			LOGW("notify_command exited with %d%s", r.exit_code,
			    r.timed_out ? " (timed out)" : "");
		notify_.reset();
	}
}

/* --- signalling ---------------------------------------------------------- */

void
Monitor::wake()
{
	if (spipe_[1] >= 0) {
		char c = 'w';
		ssize_t n = write(spipe_[1], &c, 1);
		(void)n;
	}
}

void
Monitor::drain_signals()
{
	char buf[64];
	while (spipe_[0] >= 0 && read(spipe_[0], buf, sizeof(buf)) > 0)
		;
}

/* --- state --------------------------------------------------------------- */

std::string
Monitor::state_text(double now) const
{
	std::string s;
	if (rec_.active())
		s = "recovering(" + rec_.state_name() + ")";
	else if (now < grace_until_)
		s = format("grace(%.0fs)", grace_until_ - now);
	else if (now < backoff_until_)
		s = format("backoff(%.0fs)", backoff_until_ - now);
	else
		s = "monitoring";
	return s;
}

bool
Monitor::recovery_allowed(double now) const
{
	return !rec_.active() && now >= grace_until_ && now >= backoff_until_;
}

double
Monitor::next_deadline(double now) const
{
	std::vector<double> c;
	/* Never return something that is already due: that would turn poll()
	 * into a busy loop.  Anything overdue is handled on the next wake. */
	auto add = [&c, now](double v) { if (v > now + 0.005) c.push_back(v); };
	add(next_snap_);
	add(grace_until_);
	add(backoff_until_);
	if (unhealthy_since_ > 0 && !rec_.active())
		add(unhealthy_since_ + (double)cfg_.v6_stability_seconds);
	add(notify_.deadline(now));
	if (rec_.active())
		add(rec_.next_deadline(now));
	double best = 0;
	for (double v : c)
		if (best == 0 || v < best)
			best = v;
	if (best == 0)
		best = rec_.active() ? now + 0.2 : now + 1.0;
	return best;
}

void
Monitor::start_recovery(const std::string &reason, double now)
{
	recoveries_++;
	backoff_until_ = 0;
	rec_.begin(reason, wan_, now);
	write_state_file("recovering", reason);
}

void
Monitor::recovery_done(Recovery::Outcome o, double now)
{
	if (o == Recovery::Outcome::Success) {
		ok_recoveries_++;
		unhealthy_since_ = 0;
		backoff_ = (double)cfg_.cycle_backoff_start;
		grace_until_ = now + (double)cfg_.v6_check_interval;
		backoff_until_ = 0;
		LOGI("IPv6 should be working now - resuming monitoring in %ds",
		    cfg_.v6_check_interval);
		write_state_file("monitoring", "recovery ok");
		next_snap_ = now;	/* re-read the addresses right away */
	} else {
		if (backoff_ <= 0)
			backoff_ = (double)cfg_.cycle_backoff_start;
		backoff_until_ = now + backoff_;
		LOGW("giving up for %.0fs, then trying again (WAN IPv6 is "
		    "still down)", backoff_);
		double nb = backoff_ * 2.0;
		if (nb > (double)cfg_.cycle_backoff_max)
			nb = (double)cfg_.cycle_backoff_max;
		backoff_ = nb;
		write_state_file("backoff", "recovery failed");
		next_snap_ = backoff_until_;
	}
}

/* --- periodic work ------------------------------------------------------- */

void
Monitor::on_snapshot(double now)
{
	if (!snap_.err.empty())
		LOGD("snapshot: %s", snap_.err.c_str());

	std::string w = resolve_wan(cfg_, snap_);
	if (!w.empty() && w != wan_) {
		if (!wan_.empty())
			LOGI("WAN interface is now %s (was %s)", w.c_str(),
			    wan_.c_str());
		wan_ = w;
	}
	if (wan_.empty()) {
		LOGW("cannot determine the WAN interface (no default route?) "
		    "- retrying");
		return;
	}

	Health h = evaluate_health(cfg_, snap_);
	if (h.scope_desc != prev_scope_desc_) {
		prev_scope_desc_ = h.scope_desc;
		LOGI("checking for a global IPv6 address on %s",
		    h.scope_desc.c_str());
	}

	const IfState *st = snap_.find(wan_);
	bool carrier = st != nullptr && st->exists && st->up && st->running;
	if (carrier != prev_carrier_) {
		LOGW("WAN %s carrier is %s%s", wan_.c_str(),
		    carrier ? "UP" : "DOWN",
		    st == nullptr ? " (interface missing)" : "");
		notify(carrier ? "WAN_UP" : "WAN_DOWN",
		    { format("WAN6MON_DETAIL=%s",
			st == nullptr ? "missing" : describe_if(*st).c_str()) });
		prev_carrier_ = carrier;
		if (carrier) {
			grace_until_ = now + (double)cfg_.post_change_grace;
			unhealthy_since_ = 0;
			LOGI("waiting %ds for DHCPv6-PD on the new session",
			    cfg_.post_change_grace);
		}
	}

	/* IPv4 change: the ISP swapped our address, a new IPv6 prefix is
	 * expected.  Only log it (plus hook) unless configured otherwise. */
	if (!h.wan_v4.empty() && !prev_v4_.empty() && h.wan_v4 != prev_v4_) {
		LOGI("WAN IPv4 changed: %s -> %s", prev_v4_.c_str(),
		    h.wan_v4.c_str());
		notify("IPV4_CHANGED", { format("WAN6MON_OLD_IPV4=%s",
		    prev_v4_.c_str()), format("WAN6MON_NEW_IPV4=%s",
		    h.wan_v4.c_str()) });
		unhealthy_since_ = 0;
		if (cfg_.recover_on_ipv4_change) {
			grace_until_ = now + 5;
			LOGI("recover_on_ipv4_change: checking IPv6 in 5s");
		} else {
			grace_until_ = now + (double)cfg_.post_change_grace;
			LOGI("waiting %ds for the new prefix before checking",
			    cfg_.post_change_grace);
		}
	}
	if (!h.wan_v4.empty())
		prev_v4_ = h.wan_v4;

	last_healthy_ = h;
	LOGD("health: %s", h.text().c_str());

	if (h.ok) {
		if (unhealthy_since_ > 0) {
			LOGI("IPv6 is present again: %s", h.text().c_str());
			notify("IPV6_OK", { format("WAN6MON_DETAIL=%s",
			    h.text().c_str()) });
		}
		unhealthy_since_ = 0;
		backoff_ = (double)cfg_.cycle_backoff_start;
		if (now >= backoff_until_)
			backoff_until_ = 0;
		return;
	}

	if (unhealthy_since_ == 0) {
		unhealthy_since_ = now;
		LOGW("IPv6 looks broken: %s (confirming for %ds)",
		    h.reason.c_str(), cfg_.v6_stability_seconds);
		notify("IPV6_LOST", { format("WAN6MON_DETAIL=%s",
		    h.reason.c_str()) });
	}
	if (rec_.active() || !recovery_allowed(now))
		return;
	if (now - unhealthy_since_ >= (double)cfg_.v6_stability_seconds)
		start_recovery(h.reason, now);
}

/* --- main loop ----------------------------------------------------------- */

int
Monitor::run()
{
	if (pipe2(spipe_, O_NONBLOCK) != 0) {
		LOGE("pipe2: %s", strerror(errno));
		return 1;
	}
	init_dirs();
	std::string err;
	if (!write_pidfile(err)) {
		LOGE("%s", err.c_str());
		return 1;
	}
	g_self = this;
	rec_.set_healthy([this](std::string &why) {
		Health h = evaluate_health(cfg_, snap_);
		why = h.reason;
		return h.ok;
	});
	rec_.set_notify([this](const std::string &event,
		       const std::map<std::string, std::string> &kv) {
		std::vector<std::string> env;
		for (const auto &p : kv)
			env.push_back(format("WAN6MON_%s=%s", p.first.c_str(),
			    p.second.c_str()));
		notify(event, env);
	});
	started_ = now_mono();
	backoff_ = (double)cfg_.cycle_backoff_start;
	read_prev_state();

	LOGI("wan6mon %s started: pid %ld, %s", WAN6MON_VERSION,
	    (long)getpid(), cfg_.describe().c_str());
	if (cfg_.dry_run)
		LOGI("dry-run mode: commands are logged but not executed");

	snap_ = take_snapshot();
	have_snap_ = true;
	wan_ = resolve_wan(cfg_, snap_);
	if (snap_.ifs.empty())
		LOGE("getifaddrs returned nothing: %s", snap_.err.c_str());
	for (const auto &kv : snap_.ifs)
		if (!ignored_iface(cfg_, kv.first))
			LOGD("iface %s", describe_if(kv.second).c_str());
	LOGI("WAN=%s; %s", wan_.empty() ? "?" : wan_.c_str(),
	    snap_.all_global_v6().empty()
	    ? "no global IPv6 address yet"
	    : snap_.all_global_v6().c_str());

	/* Give the box some time after a restart: radvd/dhclient6 may still
	 * be bringing the prefix up. */
	grace_until_ = started_ + (double)cfg_.post_change_grace;
	next_snap_ = started_ + 1.0;
	last_status_log_ = started_;
	last_healthy_ = evaluate_health(cfg_, snap_);
	prev_v4_ = last_healthy_.wan_v4;
	{
		const IfState *w = wan_.empty() ? nullptr : snap_.find(wan_);
		prev_carrier_ = w != nullptr && w->carrier();
	}
	write_state_file("starting", "daemon start");

	while (!stop_) {
		struct pollfd pfds[4];
		nfds_t n = 0;
		pfds[n].fd = spipe_[0];
		pfds[n].events = POLLIN;
		pfds[n].revents = 0;
		n++;
		int pfd = rec_.active() ? rec_.pcap_fd() : -1;
		bool pcap_ready = false;
		if (pfd >= 0) {
			pfds[n].fd = pfd;
			pfds[n].events = POLLIN;
			pfds[n].revents = 0;
			n++;
		}
		int cfd = rec_.proc_fd();
		bool proc_ready = false;
		if (cfd >= 0) {
			pfds[n].fd = cfd;
			pfds[n].events = POLLIN;
			pfds[n].revents = 0;
			n++;
		}
		int nfd = notify_.busy() ? notify_.fd() : -1;
		if (nfd >= 0) {
			pfds[n].fd = nfd;
			pfds[n].events = POLLIN;
			pfds[n].revents = 0;
			n++;
		}

		double now = now_mono();
		int to = poll_timeout(next_deadline(now), now, 1000);
		int rc = poll(pfds, n, to);
		now = now_mono();
		if (rc < 0 && errno != EINTR) {
			LOGE("poll: %s", strerror(errno));
			sleep(1);
			continue;
		}
		for (nfds_t i = 1; i < n; i++) {
			if (!(pfds[i].revents & (POLLIN | POLLERR | POLLHUP |
			    POLLNVAL)))
				continue;
			if (pfds[i].fd == pfd)
				pcap_ready = true;
			else if (pfds[i].fd == cfd)
				proc_ready = true;
		}

		if (pfds[0].revents & POLLIN)
			drain_signals();
		if (stop_) {
			LOGI("signal requested shutdown");
			break;
		}
		if (reload_) {
			reload_ = false;
			log_reopen();
			LOGI("SIGHUP: reopened the log file; restart the "
			    "service to apply configuration changes");
		}
		if (status_) {
			status_ = false;
			LOGI("%s", status_text().c_str());
		}
		if (force_) {
			force_ = false;
			if (!rec_.active()) {
				LOGI("SIGUSR2: forcing a recovery cycle");
				grace_until_ = backoff_until_ = 0;
				start_recovery("forced by SIGUSR2", now);
			} else {
				LOGI("SIGUSR2 ignored: a recovery is already "
				    "running");
			}
		}

		if (now >= next_snap_) {
			snap_ = take_snapshot();
			next_snap_ = now + (rec_.active() ? 2.0
			    : (double)cfg_.v6_check_interval);
			on_snapshot(now);
		}

		if (rec_.active()) {
			const IfState *w = wan_.empty() ? nullptr
			    : snap_.find(wan_);
			Recovery::Outcome o = rec_.step(now, pcap_ready,
			    proc_ready, w);
			if (o != Recovery::Outcome::Running)
				recovery_done(o, now);
		} else if (rec_.busy()) {
			rec_.pump_background(now, proc_ready);
		}

		pump_notify();

		if (now - last_status_log_ > 21600) {	/* heartbeat: 6 h */
			last_status_log_ = now;
			LOGI("%s", status_text().c_str());
		}
	}

	double up = now_mono() - started_;
	LOGI("wan6mon stopped after %.0fs (recoveries: %llu, successful: %llu)",
	    up, (unsigned long long)recoveries_,
	    (unsigned long long)ok_recoveries_);
	write_state_file("stopped", "signal");
	remove_pidfile();
	g_self = nullptr;
	return 0;
}

std::string
Monitor::status_text()
{
	std::ostringstream os;
	double now = now_mono();
	Snapshot s = have_snap_ ? snap_ : take_snapshot();
	Health h = evaluate_health(cfg_, s);
	os << "state=" << state_text(now)
	   << " uptime=" << (uint64_t)(now - started_) << "s"
	   << " recoveries=" << recoveries_ << "/" << ok_recoveries_
	   << " | " << h.text();
	if (rec_.active()) {
		const RecoveryStats &st = rec_.stats();
		os << " | recovery: reason=" << st.reason
		   << " rounds=" << st.rounds
		   << " packets=" << st.pkts
		   << " client=" << st.client_pkts
		   << " server=" << st.server_pkts
		   << " replies=" << st.replies
		   << " assignments=" << st.assignments
		   << " for " << (uint64_t)st.duration << "s";
	}
	os << " | global IPv6: "
	   << (s.all_global_v6().empty() ? "none" : s.all_global_v6());
	return os.str();
}

} /* namespace wm */
