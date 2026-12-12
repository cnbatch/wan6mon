/* capture.h - libpcap wrapper used to watch DHCPv6 on the WAN interface
 *
 * Replaces the manual `tcpdump -i pppoe0 -vv 'udp port 546 or udp port 547'`
 * with a real API consumer: pcap_create()/pcap_activate() plus a compiled
 * BPF filter, non-blocking, with a selectable fd for the event loop.
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include "dhcpv6.h"

#include <pcap.h>
#include <string>

namespace wm {

class Capture {
public:
	enum class Read { Packet, Idle, Eof, Dead, Error };

	Capture() = default;
	~Capture();
	Capture(const Capture &) = delete;
	Capture &operator=(const Capture &) = delete;

	bool open_live(const std::string &dev, const std::string &filter,
	    std::string &err);
	bool open_file(const std::string &path, std::string &err);
	void close();

	bool is_open() const { return pcp_ != nullptr; }
	bool is_file() const { return is_file_; }
	int fd() const { return fd_; }
	int datalink() const { return dlt_; }
	const std::string &device() const { return dev_; }
	uint64_t packets() const { return npkt_; }
	uint64_t drops() const { return drops_; }
	std::string last_error() const;

	Read read(Dhcp6Msg &msg, UdpPacket &up, struct timeval &ts,
	    std::string &err);
	/* Refresh drop counters (pcap_stats). */
	void poll_stats();

	/* Optional: keep the packets of this capture as a .pcap file so the
	 * episode can be analysed later in Wireshark. */
	bool save_begin(const std::string &dir, const std::string &prefix,
	    std::string &err);
	void save_end();
	const std::string &save_path() const { return save_path_; }

	static void prune(const std::string &dir, const std::string &prefix,
	    int keep);

private:
	void write_save(const struct pcap_pkthdr *h, const u_char *bytes);

	pcap_t *pcp_ = nullptr;
	pcap_dumper_t *dumper_ = nullptr;
	int fd_ = -1;
	int dlt_ = 0;
	bool is_file_ = false;
	uint64_t npkt_ = 0;
	uint64_t drops_ = 0;
	int consec_err_ = 0;
	std::string dev_;
	std::string err_;
	std::string save_path_;
};

/* pcap_datalink() name for logs. */
std::string dlt_name(int dlt);

} /* namespace wm */
