/* netinfo.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "netinfo.h"
#include "strutil.h"

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/types.h>
#include <net/route.h>

#ifndef IFA_F_DEPRECATED
#define IFA_F_DEPRECATED 0x1000	/* sys/net/if_var.h; overlaps IFF_LINK0 */
#endif
#ifndef IFA_F_TENTATIVE
#define IFA_F_TENTATIVE 0x2000
#endif

namespace wm {

bool
is_global_unicast6(const struct in6_addr &a)
{
	if (IN6_IS_ADDR_UNSPECIFIED(&a) || IN6_IS_ADDR_LOOPBACK(&a) ||
	    IN6_IS_ADDR_LINKLOCAL(&a) || IN6_IS_ADDR_SITELOCAL(&a) ||
	    IN6_IS_ADDR_MULTICAST(&a))
		return false;
	/* fc00::/7 unique-local is not routable on the Internet */
	if ((a.s6_addr[0] & 0xfe) == 0xfc)
		return false;
	/* 2000::/3 global unicast */
	return (a.s6_addr[0] & 0xe0) == 0x20;
}

unsigned
prefixlen6(const struct in6_addr &mask)
{
	unsigned n = 0;
	for (unsigned i = 0; i < 16; i++) {
		uint8_t b = mask.s6_addr[i];
		if (b == 0xff) {
			n += 8;
			continue;
		}
		while (b & 0x80) {
			n++;
			b = (uint8_t)(b << 1);
		}
		break;
	}
	return n;
}

unsigned
prefixlen4(uint32_t mask_be)
{
	struct in_addr a;
	a.s_addr = mask_be;
	uint32_t m = ntohl(a.s_addr);
	unsigned n = 0;
	while (m & 0x80000000u) {
		n++;
		m <<= 1;
	}
	return n;
}

static std::string
ntop_sa(const struct sockaddr *sa)
{
	char host[NI_MAXHOST];
	if (sa == nullptr)
		return std::string();
	socklen_t len = (socklen_t)(sa->sa_len != 0 ? sa->sa_len
						    : (sa->sa_family == AF_INET6
						       ? sizeof(struct sockaddr_in6)
						       : sizeof(struct sockaddr_in)));
	if (getnameinfo(sa, len, host, sizeof(host), nullptr, 0,
		NI_NUMERICHOST | NI_NOFQDN) != 0)
		return std::string("?");
	return std::string(host);
}

static bool
is_zero_addr(const struct sockaddr *sa)
{
	if (sa == nullptr)
		return true;
	if (sa->sa_family == AF_INET) {
		const struct sockaddr_in *s = (const struct sockaddr_in *)sa;
		return s->sin_addr.s_addr == 0;
	}
	if (sa->sa_family == AF_INET6) {
		const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)sa;
		return IN6_IS_ADDR_UNSPECIFIED(&s->sin6_addr);
	}
	return false;
}

/* The routing socket pads sockaddrs to sizeof(long). */
static size_t
sa_roundup(size_t len)
{
	return (len + sizeof(long) - 1) & ~(sizeof(long) - 1);
}

bool
dump_routes(int family, std::vector<Route> &out, std::string &err)
{
	int mib[6] = { CTL_NET, PF_ROUTE, 0, family, NET_RT_DUMP, 0 };
	size_t len = 0;
	std::vector<char> buf;

	if (sysctl(mib, 6, nullptr, &len, nullptr, 0) < 0) {
		err = format("sysctl(route size): %s", strerror(errno));
		return false;
	}
	buf.resize(len + len / 4 + 8192);
	len = buf.size();
	if (sysctl(mib, 6, buf.data(), &len, nullptr, 0) < 0) {
		err = format("sysctl(route dump): %s", strerror(errno));
		return false;
	}

	const char *p = buf.data();
	const char *end = buf.data() + len;
	while (p + sizeof(struct rt_msghdr) <= end) {
		const struct rt_msghdr *rtm = (const struct rt_msghdr *)p;
		if (rtm->rtm_msglen < sizeof(struct rt_msghdr) ||
		    p + rtm->rtm_msglen > end)
			break;
		p += rtm->rtm_msglen;
		if (rtm->rtm_version != RTM_VERSION)
			continue;
		if (rtm->rtm_type != RTM_ADD && rtm->rtm_type != RTM_GET &&
		    rtm->rtm_type != RTM_CHANGE && rtm->rtm_type != RTM_RESOLVE)
			continue;

		struct sockaddr *sa[RTAX_MAX] = { nullptr };
		const char *q = (const char *)rtm + sizeof(struct rt_msghdr);
		const char *msgend = (const char *)rtm + rtm->rtm_msglen;
		bool bad = false;
		for (int i = 0; i < RTAX_MAX; i++) {
			if (!(rtm->rtm_addrs & (1 << i)))
				continue;
			if (q + sizeof(struct sockaddr) > msgend) {
				bad = true;
				break;
			}
			sa[i] = (struct sockaddr *)q;
			if (sa[i]->sa_len == 0) {
				bad = true;
				break;
			}
			q += sa_roundup(sa[i]->sa_len);
		}
		if (bad)
			continue;

		Route r;
		r.family = sa[RTAX_DST] ? sa[RTAX_DST]->sa_family : 0;
		r.index = rtm->rtm_index;
		r.flags = (unsigned)rtm->rtm_flags;
		r.metric = (int)rtm->rtm_rmx.rmx_hopcount;
		r.dst = ntop_sa(sa[RTAX_DST]);
		r.mask = ntop_sa(sa[RTAX_NETMASK]);
		r.up = (r.flags & RTF_UP) != 0;
		r.gateway = (r.flags & RTF_GATEWAY) != 0;
		r.reject = (r.flags & RTF_REJECT) != 0;
		r.blackhole = (r.flags & RTF_BLACKHOLE) != 0;

		const struct sockaddr *gw = sa[RTAX_GATEWAY];
		if (gw != nullptr && gw->sa_family == AF_LINK) {
			const struct sockaddr_dl *sdl =
			    (const struct sockaddr_dl *)gw;
			r.gw = std::string("<link>");
			if (r.index == 0 && sdl->sdl_index > 0)
				r.index = sdl->sdl_index;
		} else if (gw != nullptr) {
			r.gw = ntop_sa(gw);
		}

		/* A default route: destination 0.0.0.0/0 or ::/0. */
		bool dst_zero = is_zero_addr(sa[RTAX_DST]);
		bool mask_zero = sa[RTAX_NETMASK] == nullptr ||
		    is_zero_addr(sa[RTAX_NETMASK]) ||
		    (sa[RTAX_NETMASK]->sa_family == AF_INET6 &&
			prefixlen6(((const struct sockaddr_in6 *)
				sa[RTAX_NETMASK])->sin6_addr) == 0) ||
		    (sa[RTAX_NETMASK]->sa_family == AF_INET &&
			prefixlen4(((const struct sockaddr_in *)
				sa[RTAX_NETMASK])->sin_addr.s_addr) == 0);
		r.is_default = dst_zero && mask_zero;
		out.push_back(r);
	}
	return true;
}

const IfState *
Snapshot::find(const std::string &name) const
{
	auto it = ifs.find(name);
	return it == ifs.end() ? nullptr : &it->second;
}

const Route *
Snapshot::def_route(int family) const
{
	const Route *best = nullptr;
	for (const auto &r : routes) {
		if (r.family != family || !r.is_default || !r.up)
			continue;
		if (r.reject || r.blackhole)
			continue;
		if (best == nullptr || r.metric < best->metric)
			best = &r;
	}
	return best;
}

std::string
Snapshot::default_route_iface(int family, std::string *gw) const
{
	const Route *r = def_route(family);
	if (r == nullptr)
		return std::string();
	if (gw != nullptr)
		*gw = r->gw;
	for (const auto &kv : ifs)
		if (r->index != 0 && kv.second.index == r->index)
			return kv.first;
	char nbuf[IF_NAMESIZE];
	if (r->index != 0 && if_indextoname(r->index, nbuf) != nullptr)
		return std::string(nbuf);
	return std::string();
}

std::string
Snapshot::all_global_v6() const
{
	std::vector<std::string> parts;
	for (const auto &kv : ifs) {
		for (const auto &a : kv.second.v6) {
			if (!a.global)
				continue;
			parts.push_back(format("%s=%s/%u%s%s", kv.first.c_str(),
			    a.addr.c_str(), a.prefixlen,
			    a.deprecated ? " (deprecated)" : "",
			    a.tentative ? " (tentative)" : ""));
		}
	}
	return str_join(parts, ", ");
}

Snapshot
take_snapshot()
{
	Snapshot s;

	struct ifaddrs *ifap = nullptr;
	if (getifaddrs(&ifap) != 0) {
		s.err = format("getifaddrs: %s", strerror(errno));
		return s;
	}

	for (struct ifaddrs *ifa = ifap; ifa != nullptr; ifa = ifa->ifa_next) {
		if (ifa->ifa_name == nullptr)
			continue;
		IfState &st = s.ifs[ifa->ifa_name];
		if (st.name.empty())
			st.name = ifa->ifa_name;
		st.exists = true;
		unsigned f = ifa->ifa_flags;
		if (f & IFF_UP)
			st.up = true;
		if (f & IFF_RUNNING)
			st.running = true;

		if (ifa->ifa_addr == nullptr)
			continue;

		switch (ifa->ifa_addr->sa_family) {
		case AF_LINK: {
			if (ifa->ifa_data != nullptr) {
				const struct if_data *d =
				    (const struct if_data *)ifa->ifa_data;
				st.hdrlen = d->ifi_hdrlen;
				st.inbytes = d->ifi_ibytes;
				st.outbytes = d->ifi_obytes;
				st.inpkts = d->ifi_ipackets;
				st.outpkts = d->ifi_opackets;
				st.link_state = d->ifi_link_state;
				st.epoch = (int64_t)d->ifi_epoch;
			}
			const struct sockaddr_dl *sdl =
			    (const struct sockaddr_dl *)ifa->ifa_addr;
			if (sdl->sdl_index > 0)
				st.index = sdl->sdl_index;
			if (sdl->sdl_alen == 6) {
				const unsigned char *cp =
				    (const unsigned char *)LLADDR(sdl);
				st.hwaddr = format("%02x:%02x:%02x:%02x:%02x:%02x",
				    cp[0], cp[1], cp[2], cp[3], cp[4], cp[5]);
			}
			break;
		}
		case AF_INET: {
			const struct sockaddr_in *sin =
			    (const struct sockaddr_in *)ifa->ifa_addr;
			char host[INET_ADDRSTRLEN];
			if (inet_ntop(AF_INET, &sin->sin_addr, host,
			    sizeof(host)) != nullptr)
				st.v4.push_back(host);
			break;
		}
		case AF_INET6: {
			const struct sockaddr_in6 *sin6 =
			    (const struct sockaddr_in6 *)ifa->ifa_addr;
			V6Addr a;
			a.addr = ntop_sa(ifa->ifa_addr);
			a.ifa_flags = f;
			a.deprecated = (f & IFA_F_DEPRECATED) != 0;
			a.tentative = (f & IFA_F_TENTATIVE) != 0;
			a.global = is_global_unicast6(sin6->sin6_addr);
			a.prefixlen = 0;
			if (ifa->ifa_netmask != nullptr &&
			    ifa->ifa_netmask->sa_family == AF_INET6)
				a.prefixlen = prefixlen6(
				    ((const struct sockaddr_in6 *)
					ifa->ifa_netmask)->sin6_addr);
			st.v6.push_back(a);
			break;
		}
		default:
			break;
		}
	}
	freeifaddrs(ifap);

	for (auto &kv : s.ifs) {
		if (kv.second.index == 0) {
			unsigned idx = if_nametoindex(kv.first.c_str());
			if (idx != 0)
				kv.second.index = idx;
		}
	}

	std::string rerr;
	if (!dump_routes(AF_INET, s.routes, rerr))
		s.err = rerr;
	if (!dump_routes(AF_INET6, s.routes, rerr) && s.err.empty())
		s.err = rerr;
	return s;
}

std::string
describe_if(const IfState &st)
{
	std::vector<std::string> v4s = st.v4;
	std::vector<std::string> v6s;
	for (const auto &a : st.v6)
		v6s.push_back(a.addr);
	const char *ls = st.link_state == LINK_STATE_UP ? "up" :
	    st.link_state == LINK_STATE_DOWN ? "down" : "unknown";
	std::string ll = st.hwaddr.empty() ? std::string()
	    : format(" lladdr=%s", st.hwaddr.c_str());
	return format("%s idx=%u %s%s carrier=%s state=%s hdr=%u%s "
	    "rx=%llu tx=%llu v4=[%s] v6=[%s]",
	    st.name.c_str(), st.index, st.up ? "UP" : "down",
	    st.running ? ",RUNNING" : ",!RUNNING",
	    st.carrier() ? "yes" : "no", ls, st.hdrlen, ll.c_str(),
	    (unsigned long long)st.inbytes, (unsigned long long)st.outbytes,
	    str_join(v4s, " ").c_str(), str_join(v6s, " ").c_str());
}

} /* namespace wm */
