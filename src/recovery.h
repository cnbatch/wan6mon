/* recovery.h - the automated version of the manual procedure:
 *
 *   tcpdump -i pppoe0 -vv 'udp port 546 or udp port 547'   (libpcap here)
 *   configctl interface reconfigure wan
 *   ... if 5 client packets go unanswered -> reconfigure again
 *   ... stop when a REPLY actually assigns a prefix/address
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include "asyncproc.h"
#include "capture.h"
#include "config.h"
#include "dhcpv6.h"
#include "netinfo.h"

#include <functional>
#include <map>
#include <string>
#include <vector>

namespace wm {

struct RecoveryStats {
	int rounds = 0;
	uint64_t pkts = 0;
	uint64_t client_pkts = 0;
	uint64_t server_pkts = 0;
	uint64_t advertises = 0;
	uint64_t replies = 0;
	uint64_t assignments = 0;
	uint64_t drops = 0;
	double started = 0;
	double duration = 0;
	std::string reason;
	std::string last_trigger;
	std::string assignment;		/* prefix / address we saw */
};

class Recovery {
public:
	enum class Outcome { Running, Success, Failed };
	using HealthyFn = std::function<bool(std::string &why)>;
	using NotifyFn =
	    std::function<void(const std::string &event,
		const std::map<std::string, std::string> &kv)>;

	Recovery(const Config &cfg, HealthyFn healthy, NotifyFn notify);

	void set_healthy(HealthyFn f) { healthy_ = std::move(f); }
	void set_notify(NotifyFn f) { notify_ = std::move(f); }

	void begin(const std::string &reason, const std::string &wan,
	    double now);
	void cancel();
	bool active() const { return active_; }
	/* A command may still be running after the episode ended: we never
	 * kill configctl mid-reconfigure, we just let it finish. */
	bool busy() const { return cmd_.busy(); }
	void pump_background(double now, bool proc_ready);

	int pcap_fd() const { return cap_.fd(); }
	int proc_fd() const { return cmd_.busy() ? cmd_.fd() : -1; }
	double next_deadline(double now) const;
	/* wan may be nullptr when the interface is gone. */
	Outcome step(double now, bool pcap_ready, bool proc_ready,
	    const IfState *wan);

	const RecoveryStats &stats() const { return stats_; }
	std::string state_name() const;
	static const char *outcome_name(Outcome o);

private:
	struct Txn {
		uint32_t xid = 0;
		bool wants_pd = false;
		bool wants_na = false;
		int client_msgs = 0;
		int server_msgs = 0;
		bool responded = false;
		bool pd_ok = false;
		bool na_ok = false;
		double first = 0;
		double last_client = 0;
		double last_server = 0;
		std::string prefix;
	};

	void finish(Outcome o, const std::string &why, double now);
	bool open_capture(double now, const std::string &wan);
	std::string capture_error() const { return capture_err_; }
	void note_packet(double now, const UdpPacket &up, const Dhcp6Msg &m);
	const Txn *find_stalled_txn() const;
	bool run_command(double now, const std::string &why);
	void command_done(double now);
	void purge_txns(double now);
	void log_counters(const char *prefix) const;

	const Config &cfg_;
	HealthyFn healthy_;
	NotifyFn notify_;

	Capture cap_;
	AsyncProc cmd_;
	std::vector<std::string> queue_;
	bool pending_trigger_ = false;
	bool cmd_pending_ = false;
	std::string pending_why_;

	bool active_ = false;
	int replay_pass_ = 0;
	enum class St { WaitIface, Capture, Verify } st_ = St::WaitIface;
	bool replay_ = false;
	std::string wan_;

	std::map<uint32_t, Txn> txns_;
	double t_start_ = 0, t_round_start_ = 0, t_last_client_ = 0;
	double t_assignment_ = 0, t_wait_iface_ = 0, t_next_cmd_ = 0;
	double t_last_check_ = 0, t_last_cap_err_log_ = 0;
	bool assignment_pending_ = false;
	std::string reason_, assignment_;
	std::string capture_err_;

	RecoveryStats stats_;
};

} /* namespace wm */
