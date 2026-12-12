/* capture.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "capture.h"
#include "log.h"
#include "strutil.h"

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace wm {

Capture::~Capture()
{
	close();
}

std::string
dlt_name(int dlt)
{
	const char *n = pcap_datalink_val_to_name(dlt);
	const char *d = pcap_datalink_val_to_description(dlt);
	if (n == nullptr)
		return format("DLT %d", dlt);
	return d != nullptr ? format("%s (%s)", n, d) : std::string(n);
}

static bool
set_nonblock(pcap_t *p, std::string &err)
{
	char ebuf[PCAP_ERRBUF_SIZE];
	if (pcap_setnonblock(p, 1, ebuf) != 0) {
		err = format("pcap_setnonblock: %s", ebuf);
		return false;
	}
	return true;
}

bool
Capture::open_live(const std::string &dev, const std::string &filter,
    std::string &err)
{
	close();
	char ebuf[PCAP_ERRBUF_SIZE];
	ebuf[0] = '\0';

	pcp_ = pcap_create(dev.c_str(), ebuf);
	if (pcp_ == nullptr) {
		err = format("pcap_create(%s): %s", dev.c_str(), ebuf);
		return false;
	}
	pcap_set_snaplen(pcp_, 262144);
	pcap_set_promisc(pcp_, 1);
	pcap_set_timeout(pcp_, 200);
	pcap_set_buffer_size(pcp_, 4 * 1024 * 1024);
	int rc = pcap_activate(pcp_);
	if (rc < 0) {
		err = format("pcap_activate(%s): %s%s%s", dev.c_str(),
		    pcap_statustostr(rc),
		    ebuf[0] ? ": " : "", ebuf);
		pcap_close(pcp_);
		pcp_ = nullptr;
		return false;
	}
	if (rc > 0)
		LOGD("pcap_activate(%s): warning %s", dev.c_str(),
		    pcap_statustostr(rc));

	struct bpf_program bp = {};
	ebuf[0] = '\0';
	if (!filter.empty() &&
	    pcap_compile(pcp_, &bp, filter.c_str(), 1, PCAP_NETMASK_UNKNOWN) < 0) {
		err = format("pcap_compile('%s'): %s", filter.c_str(),
		    pcap_geterr(pcp_));
		pcap_close(pcp_);
		pcp_ = nullptr;
		return false;
	}
	if (!filter.empty()) {
		if (pcap_setfilter(pcp_, &bp) < 0) {
			err = format("pcap_setfilter: %s", pcap_geterr(pcp_));
			pcap_freecode(&bp);
			pcap_close(pcp_);
			pcp_ = nullptr;
			return false;
		}
		pcap_freecode(&bp);
	}

	if (!set_nonblock(pcp_, err)) {
		pcap_close(pcp_);
		pcp_ = nullptr;
		return false;
	}

	fd_ = pcap_get_selectable_fd(pcp_);
	dlt_ = pcap_datalink(pcp_);
	is_file_ = false;
	dev_ = dev;
	npkt_ = 0;
	drops_ = 0;
	consec_err_ = 0;
	err_.clear();
	return true;
}

bool
Capture::open_file(const std::string &path, std::string &err)
{
	close();
	char ebuf[PCAP_ERRBUF_SIZE];
	ebuf[0] = '\0';
	pcp_ = pcap_open_offline(path.c_str(), ebuf);
	if (pcp_ == nullptr) {
		err = format("pcap_open_offline(%s): %s", path.c_str(), ebuf);
		return false;
	}
	fd_ = -1;
	dlt_ = pcap_datalink(pcp_);
	is_file_ = true;
	dev_ = path;
	npkt_ = 0;
	consec_err_ = 0;
	err_.clear();
	return true;
}

void
Capture::close()
{
	if (dumper_ != nullptr) {
		pcap_dump_close(dumper_);
		dumper_ = nullptr;
	}
	if (pcp_ != nullptr) {
		pcap_close(pcp_);
		pcp_ = nullptr;
	}
	fd_ = -1;
	is_file_ = false;
}

std::string
Capture::last_error() const
{
	if (pcp_ != nullptr) {
		const char *e = pcap_geterr(pcp_);
		if (e != nullptr && e[0] != '\0')
			return std::string(e);
	}
	return err_;
}

void
Capture::poll_stats()
{
	if (pcp_ == nullptr || is_file_)
		return;
	struct pcap_stat st;
	if (pcap_stats(pcp_, &st) == 0) {
		drops_ = st.ps_drop + st.ps_ifdrop;
		npkt_ = st.ps_recv;
	}
}

Capture::Read
Capture::read(Dhcp6Msg &msg, UdpPacket &up, struct timeval &ts,
    std::string &err)
{
	if (pcp_ == nullptr) {
		err = "capture closed";
		return Read::Error;
	}
	struct pcap_pkthdr *h = nullptr;
	const u_char *bytes = nullptr;
	int rc = pcap_next_ex(pcp_, &h, &bytes);
	if (rc == 1) {
		consec_err_ = 0;
		ts = h->ts;
		write_save(h, bytes);
		if (decode_udp(bytes, h->caplen, dlt_, up) && up.parsed)
			parse_dhcp6(up.payload, up.plen, msg);
		else
			msg = Dhcp6Msg();
		return Read::Packet;
	}
	if (rc == 0)
		return Read::Idle;
	if (rc == PCAP_ERROR_BREAK)
		return is_file_ ? Read::Eof : Read::Idle;

	err_ = last_error();
	std::string e = err_;
	if (e.empty())
		e = format("%s (errno %d)", pcap_statustostr(rc), errno);
	consec_err_++;

	bool fatal = errno == ENETDOWN || errno == ENXIO || errno == ENODEV ||
	    errno == EBADF || errno == EIO || errno == ENETUNREACH;
	bool gone = e.find("disappeared") != std::string::npos ||
	    e.find("not currently up") != std::string::npos ||
	    e.find("down") != std::string::npos;
	err = e;
	if (fatal || gone || consec_err_ > 20)
		return Read::Dead;
	return Read::Error;
}

/* --- save files ---------------------------------------------------------- */

void
Capture::write_save(const struct pcap_pkthdr *h, const u_char *bytes)
{
	if (dumper_ != nullptr)
		pcap_dump((u_char *)dumper_, h, bytes);
}


bool
Capture::save_begin(const std::string &dir, const std::string &prefix,
    std::string &err)
{
	save_end();
	if (pcp_ == nullptr || is_file_ || dir.empty())
		return false;
	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	struct tm tm;
	localtime_r(&ts.tv_sec, &tm);
	char stamp[32];
	strftime(stamp, sizeof(stamp), "%Y%m%d-%H%M%S", &tm);
	save_path_ = format("%s/%s-%s-%s.pcap", dir.c_str(), prefix.c_str(),
	    stamp, dev_.c_str());
	dumper_ = pcap_dump_open(pcp_, save_path_.c_str());
	if (dumper_ == nullptr) {
		err = format("pcap_dump_open(%s): %s", save_path_.c_str(),
		    pcap_geterr(pcp_));
		save_path_.clear();
		return false;
	}
	return true;
}

void
Capture::save_end()
{
	if (dumper_ != nullptr) {
		pcap_dump_flush(dumper_);
		pcap_dump_close(dumper_);
		dumper_ = nullptr;
	}
}

void
Capture::prune(const std::string &dir, const std::string &prefix, int keep)
{
	if (dir.empty() || keep <= 0)
		return;
	DIR *d = opendir(dir.c_str());
	if (d == nullptr)
		return;
	std::vector<std::string> names;
	struct dirent *de;
	std::string pat = prefix + "-";
	while ((de = readdir(d)) != nullptr) {
		std::string n = de->d_name;
		if (!starts_with(n, pat) || !ends_with(n, ".pcap"))
			continue;
		names.push_back(n);
	}
	closedir(d);
	if ((int)names.size() <= keep)
		return;
	/* Timestamped names sort chronologically. */
	std::sort(names.begin(), names.end());
	size_t del = names.size() - (size_t)keep;
	for (size_t i = 0; i < del; i++) {
		std::string p = dir + "/" + names[i];
		if (unlink(p.c_str()) == 0)
			LOGI("removed old capture %s", p.c_str());
	}
}

} /* namespace wm */
