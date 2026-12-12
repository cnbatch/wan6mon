/* netinfo.h - interface / address / route inventory through system APIs
 *
 * Everything here uses getifaddrs(3), sysctl(3) on net.route (NET_RT_DUMP)
 * and if_nametoindex(3): no shelling out to ifconfig(8) or netstat(1).
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <cstdint>
#include <map>
#include <netinet/in.h>
#include <string>
#include <vector>

namespace wm {

struct V6Addr {
	std::string addr;		/* numeric, with %zone when scoped */
	unsigned prefixlen = 0;
	bool global = false;		/* 2000::/3 usable for health checks */
	bool deprecated = false;
	bool tentative = false;
	unsigned ifa_flags = 0;
};

struct IfState {
	std::string name;
	unsigned index = 0;
	bool exists = false;
	bool up = false;
	bool running = false;
	unsigned link_state = 0;	/* LINK_STATE_* */
	unsigned hdrlen = 0;		/* ifi_hdrlen, media header length */
	uint64_t inbytes = 0, outbytes = 0;
	uint64_t inpkts = 0, outpkts = 0;
	int64_t epoch = 0;		/* ifi_epoch: attach time (0 == old kernel) */
	std::vector<std::string> v4;	/* IPv4 addresses */
	std::vector<V6Addr> v6;
	std::string hwaddr;		/* etheraddr if available */

	bool carrier() const { return exists && up && running; }
};

struct Route {
	int family = 0;
	std::string dst;
	std::string gw;
	std::string mask;
	unsigned index = 0;
	unsigned flags = 0;
	int metric = 0;
	bool is_default = false;
	bool up = false, gateway = false, reject = false, blackhole = false;
};

struct Snapshot {
	std::map<std::string, IfState> ifs;
	std::vector<Route> routes;
	std::string err;

	const IfState *find(const std::string &name) const;
	const Route *def_route(int family) const;	/* UP, non-reject */
	std::string default_route_iface(int family, std::string *gw = nullptr) const;
	std::string all_global_v6() const;	/* "em0=2001:db8::1, ..." */
};

bool is_global_unicast6(const struct in6_addr &a);
/* Prefix length of a netmask sockaddr (or of an in6_addr/in_addr). */
unsigned prefixlen6(const struct in6_addr &mask);
unsigned prefixlen4(uint32_t mask_be);

Snapshot take_snapshot();
/* Appends routes of one address family (AF_INET / AF_INET6). */
bool dump_routes(int family, std::vector<Route> &out, std::string &err);

std::string describe_if(const IfState &st);

} /* namespace wm */
