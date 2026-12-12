/* dhcpv6.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "dhcpv6.h"
#include "strutil.h"

#include <sys/socket.h>
#include <sys/types.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <pcap/dlt.h>
#include <arpa/inet.h>
#include <cstring>

#ifndef ETHERTYPE_IPV6
#define ETHERTYPE_IPV6 0x86DD
#endif
#ifndef ETHERTYPE_IP
#define ETHERTYPE_IP 0x0800
#endif
#ifndef ETHERTYPE_VLAN
#define ETHERTYPE_VLAN 0x8100
#endif
#ifndef ETHERTYPE_QINQ
#define ETHERTYPE_QINQ 0x88A8
#endif
/* PPP protocol numbers (RFC 5072). */
#define PPP_IP6 0x0057
#define PPP_IP 0x0021

namespace wm {

const char *
d6_type_name(uint8_t t)
{
	switch (t) {
	case D6_SOLICIT: return "SOLICIT";
	case D6_ADVERTISE: return "ADVERTISE";
	case D6_REQUEST: return "REQUEST";
	case D6_CONFIRM: return "CONFIRM";
	case D6_RENEW: return "RENEW";
	case D6_REBIND: return "REBIND";
	case D6_REPLY: return "REPLY";
	case D6_RELEASE: return "RELEASE";
	case D6_DECLINE: return "DECLINE";
	case D6_RECONFIGURE: return "RECONFIGURE";
	case D6_INFO_REQUEST: return "INFO-REQUEST";
	case D6_RELAY_FORW: return "RELAY-FORW";
	case D6_RELAY_REPLY: return "RELAY-REPLY";
	default: return "UNKNOWN";
	}
}

const char *
d6_status_name(uint16_t c)
{
	/* RFC 8415 section 21.13, Table 3 */
	switch (c) {
	case 0: return "Success";
	case 1: return "UnspecFail";
	case 2: return "NoAddrsAvail";
	case 3: return "NoBinding";
	case 4: return "NotOnLink";
	case 5: return "UseMulticast";
	case 6: return "NoPrefixAvail";
	default: return "Status?";
	}
}

bool
d6_type_from_client(uint8_t t)
{
	switch (t) {
	case D6_SOLICIT:
	case D6_REQUEST:
	case D6_CONFIRM:
	case D6_RENEW:
	case D6_REBIND:
	case D6_INFO_REQUEST:
	case D6_RELEASE:
	case D6_DECLINE:
		return true;
	default:
		return false;
	}
}

std::string
D6Prefix::text() const
{
	std::string s = format("%s/%u pltime=%u vltime=%u", prefix.c_str(),
	    plen, pltime, vltime);
	if (status >= 0)
		s += format(" status=%s", d6_status_name((uint16_t)status));
	return s;
}

bool
D6Ia::has_usable_prefix() const
{
	for (const auto &p : prefixes)
		if (p.usable())
			return true;
	return false;
}

bool
D6Ia::has_usable_addr() const
{
	for (const auto &a : addrs)
		if (a.usable())
			return true;
	return false;
}

bool
Dhcp6Msg::has_usable_prefix() const
{
	for (const auto &ia : ias)
		if (ia.has_usable_prefix())
			return true;
	return false;
}

bool
Dhcp6Msg::has_usable_address() const
{
	for (const auto &ia : ias)
		if (ia.has_usable_addr())
			return true;
	return false;
}

/* Only a REPLY actually assigns; an ADVERTISE merely offers (the client may
 * still fail to select it).  Both are reported, but `assignment()` is true
 * for REPLY only, matching "真正的IPv6地址分配packet". */
bool
Dhcp6Msg::assignment() const
{
	if (!parsed || from_client)
		return false;
	if (msg_type != D6_REPLY)
		return false;
	return has_usable_prefix() || has_usable_address();
}

std::string
Dhcp6Msg::prefixes_text() const
{
	std::vector<std::string> v;
	for (const auto &ia : ias)
		for (const auto &p : ia.prefixes)
			v.push_back(p.text());
	return str_join(v, "; ");
}

std::string
Dhcp6Msg::summary() const
{
	std::string s = format("%s xid=%06x %s", msg_name.c_str(), xid,
	    from_client ? "client->server" : "server->client");
	if (elapsed_ms >= 0)
		s += format(" elapsed=%dms", elapsed_ms);
	if (has_ia_pd)
		s += " IA_PD";
	if (has_ia_na)
		s += " IA_NA";
	for (const auto &ia : ias) {
		if (ia.status > 0)
			s += format(" ia%s=%s",
			    ia.type == D6OPT_IA_PD ? "_pd" : "_na",
			    d6_status_name((uint16_t)ia.status));
		for (const auto &a : ia.addrs)
			if (a.usable())
				s += format(" addr=%s/%u", a.addr.c_str(),
				    a.pltime);
	}
	std::string p = prefixes_text();
	if (!p.empty())
		s += " prefix[" + p + "]";
	if (status > 0)
		s += format(" status=%s", d6_status_name((uint16_t)status));
	return s;
}

/* --- decoding ------------------------------------------------------------ */

static uint16_t
rd16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t
rd32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	    ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static std::string
hexify(const uint8_t *p, size_t n, size_t maxb = 10)
{
	std::string s;
	for (size_t i = 0; i < n && i < maxb; i++)
		s += format("%02x", p[i]);
	if (n > maxb)
		s += "..";
	return s;
}

/* Where parsed options are stored.  Pointers so that nested option lists
 * (inside an IA) can write into the owning D6Ia. */
struct OptSink {
	int *status = nullptr;
	std::string *status_text = nullptr;
	std::vector<D6Addr> *addrs = nullptr;
	std::vector<D6Prefix> *prefixes = nullptr;
	int *elapsed = nullptr;
	bool *rapid = nullptr;
	std::string *client_id = nullptr;
	std::string *server_id = nullptr;
	std::vector<D6Ia> *ias = nullptr;
};

static void parse_options(const uint8_t *v, size_t len, OptSink &sink);

static void
parse_status(const uint8_t *v, size_t len, OptSink &sink)
{
	if (sink.status == nullptr || len < 2)
		return;
	*sink.status = rd16(v);
	if (sink.status_text != nullptr && len >= 4) {
		size_t tl = rd16(v + 2);
		if (tl > len - 4)
			tl = len - 4;
		sink.status_text->assign((const char *)v + 4, tl);
	}
}

static void
parse_ia(const uint8_t *v, size_t len, OptSink &sink, uint16_t ia_type)
{
	if (len < 12 || sink.ias == nullptr)
		return;
	D6Ia ia;
	ia.type = ia_type;
	ia.iaid = rd32(v);
	ia.t1 = rd32(v + 4);
	ia.t2 = rd32(v + 8);

	OptSink nested;
	nested.status = &ia.status;
	nested.status_text = &ia.status_text;
	nested.addrs = &ia.addrs;
	nested.prefixes = &ia.prefixes;
	parse_options(v + 12, len - 12, nested);

	sink.ias->push_back(ia);
}

static void
parse_ia_addr(const uint8_t *v, size_t len, OptSink &sink)
{
	if (len < 24 || sink.addrs == nullptr)
		return;
	D6Addr a;
	char buf[INET6_ADDRSTRLEN];
	if (inet_ntop(AF_INET6, v, buf, sizeof(buf)) == nullptr)
		return;
	a.addr = buf;
	a.pltime = rd32(v + 16);
	a.vltime = rd32(v + 20);
	if (len > 24) {
		OptSink nested;
		nested.status = &a.status;
		parse_options(v + 24, len - 24, nested);
	}
	sink.addrs->push_back(a);
}

static void
parse_pd_prefix(const uint8_t *v, size_t len, OptSink &sink)
{
	if (len < 25 || sink.prefixes == nullptr)
		return;
	D6Prefix p;
	/* RFC 8415 section 21.22, Figure 36: preferred-lifetime,
	 * valid-lifetime, prefix-length, IPv6-prefix, IAprefix-options. */
	p.pltime = rd32(v);
	p.vltime = rd32(v + 4);
	p.plen = v[8];
	if (p.plen > 128)
		return;
	char buf[INET6_ADDRSTRLEN];
	if (inet_ntop(AF_INET6, v + 9, buf, sizeof(buf)) == nullptr)
		return;
	p.prefix = buf;
	if (len > 25) {
		OptSink nested;
		nested.status = &p.status;
		parse_options(v + 25, len - 25, nested);
	}
	sink.prefixes->push_back(p);
}

static void
parse_options(const uint8_t *v, size_t len, OptSink &sink)
{
	size_t off = 0;
	int guard = 0;
	while (off + 4 <= len && guard++ < 512) {
		uint16_t code = rd16(v + off);
		size_t olen = rd16(v + off + 2);
		if (olen > len - off - 4)
			olen = len - off - 4;	/* truncated by snapshot */
		const uint8_t *ov = v + off + 4;
		switch (code) {
		case D6OPT_CLIENT_ID:
			if (sink.client_id != nullptr)
				*sink.client_id = hexify(ov, olen);
			break;
		case D6OPT_SERVER_ID:
			if (sink.server_id != nullptr)
				*sink.server_id = hexify(ov, olen);
			break;
		case D6OPT_IA_NA:
			if (olen >= 12)
				parse_ia(ov, olen, sink, D6OPT_IA_NA);
			break;
		case D6OPT_IA_PD:
			if (olen >= 12)
				parse_ia(ov, olen, sink, D6OPT_IA_PD);
			break;
		case D6OPT_IA_ADDR:
			parse_ia_addr(ov, olen, sink);
			break;
		case D6OPT_IA_PD_PREFIX:
			parse_pd_prefix(ov, olen, sink);
			break;
		case D6OPT_STATUS_CODE:
			parse_status(ov, olen, sink);
			break;
		case D6OPT_ELAPSED_TIME:
			if (olen >= 2 && sink.elapsed != nullptr)
				*sink.elapsed = (int)rd16(ov) * 10;
			break;
		case D6OPT_RAPID_COMMIT:
			if (sink.rapid != nullptr)
				*sink.rapid = true;
			break;
		default:
			break;
		}
		off += 4 + olen;
	}
}

bool
parse_dhcp6(const uint8_t *data, size_t len, Dhcp6Msg &out)
{
	out = Dhcp6Msg();
	if (len < 4)
		return false;
	uint8_t t = data[0];
	if (t < D6_SOLICIT || t > D6_RELAY_REPLY)
		return false;
	if (t == D6_RELAY_FORW || t == D6_RELAY_REPLY) {
		/* Relays are not used on a customer WAN access interface;
		 * report the type only, so operators notice. */
		out.parsed = true;
		out.msg_type = t;
		out.msg_name = d6_type_name(t);
		return true;
	}
	out.parsed = true;
	out.msg_type = t;
	out.msg_name = d6_type_name(t);
	out.xid = ((uint32_t)data[1] << 16) | ((uint32_t)data[2] << 8) |
	    (uint32_t)data[3];
	out.from_client = d6_type_from_client(t);

	OptSink sink;
	int status = -1;
	sink.status = &status;
	sink.status_text = &out.status_text;
	sink.elapsed = &out.elapsed_ms;
	sink.rapid = &out.rapid_commit;
	sink.client_id = &out.client_id;
	sink.server_id = &out.server_id;
	sink.ias = &out.ias;
	parse_options(data + 4, len - 4, sink);
	out.status = status;
	for (const auto &ia : out.ias) {
		if (ia.type == D6OPT_IA_PD)
			out.has_ia_pd = true;
		else if (ia.type == D6OPT_IA_NA)
			out.has_ia_na = true;
	}
	return true;
}

/* --- link/network layers ------------------------------------------------- */

static bool
looks_like_ip6(const uint8_t *p, size_t avail)
{
	if (avail < 40)
		return false;
	if ((p[0] >> 4) != 6)
		return false;
	size_t plen = (size_t)(((size_t)p[4] << 8) | p[5]);
	return plen + 40 <= avail + 40 && plen <= 65535;
}

/* Fallback for link-layer types we do not know precisely: find the IPv6
 * header at a small set of plausible offsets. */
static bool
guess_ip6_offset(const uint8_t *pkt, size_t caplen, size_t &off)
{
	static const size_t cand[] = { 4, 8, 12, 14, 16, 18, 20, 22, 24, 26 };
	for (size_t c : cand) {
		if (c >= caplen)
			break;
		if (looks_like_ip6(pkt + c, caplen - c)) {
			off = c;
			return true;
		}
	}
	return false;
}

static bool
parse_ip6_udp(const uint8_t *l3, size_t l3len, UdpPacket &o)
{
	if (l3len < 40 || (l3[0] >> 4) != 6)
		return false;
	o.family = AF_INET6;
	size_t hdr = 40;
	uint8_t nh = l3[6];

	/* Walk extension headers until UDP (17) or give up. */
	int guard = 0;
	while (nh != 17 && nh != 59 && guard++ < 8) {
		size_t avail = hdr;
		if (avail + 2 > l3len)
			return false;
		size_t ext_len = ((size_t)l3[avail + 1] + 1) * 8;
		if (nh == 44)		/* fragment header is fixed 8 bytes */
			ext_len = 8;
		if (nh == 51 || nh == 50)	/* AH/EH: not expected here */
			ext_len = ((size_t)l3[avail + 1] + 2) * 4;
		if (avail + ext_len > l3len)
			return false;
		nh = l3[avail];
		hdr += ext_len;
	}
	if (nh != 17)
		return false;
	if (hdr + 8 > l3len)
		return false;

	uint16_t ulen = (uint16_t)(((uint16_t)l3[hdr + 4] << 8) | l3[hdr + 5]);
	const uint8_t *payload = l3 + hdr + 8;
	size_t avail = l3len - (hdr + 8);
	if (ulen >= 8 && (size_t)(ulen - 8) < avail)
		avail = (size_t)(ulen - 8);
	if (avail < 4)
		return false;

	char buf[INET6_ADDRSTRLEN];
	if (inet_ntop(AF_INET6, l3 + 8, buf, sizeof(buf)) == nullptr)
		return false;
	o.src = buf;
	if (inet_ntop(AF_INET6, l3 + 24, buf, sizeof(buf)) == nullptr)
		return false;
	o.dst = buf;
	o.sport = (uint16_t)(((uint16_t)l3[hdr] << 8) | l3[hdr + 1]);
	o.dport = (uint16_t)(((uint16_t)l3[hdr + 2] << 8) | l3[hdr + 3]);
	o.payload = payload;
	o.plen = avail;
	o.parsed = true;
	return true;
}

bool
decode_udp(const uint8_t *pkt, size_t caplen, int dlt, UdpPacket &o)
{
	o = UdpPacket();
	if (pkt == nullptr || caplen < 20)
		return false;

	size_t off = 0;
	bool have_ethertype = false;
	uint16_t etype = 0;

	switch (dlt) {
	case DLT_NULL:
	case DLT_LOOP: {
		if (caplen < 4)
			return false;
		uint32_t fam = (dlt == DLT_LOOP) ? rd32(pkt)
					 : (uint32_t)pkt[0] | ((uint32_t)pkt[1] << 8) |
						    ((uint32_t)pkt[2] << 16) |
						    ((uint32_t)pkt[3] << 24);
		if (fam != (uint32_t)AF_INET6)
			return false;
		off = 4;
		break;
	}
	case DLT_EN10MB: {
		if (caplen < 14)
			return false;
		/* Ethernet: dst(6) src(6) type(2); VLAN tags sit in front of
		 * the final type field, so walk them first, then step over it. */
		off = 12;
		etype = rd16(pkt + off);
		int guard = 0;
		while ((etype == ETHERTYPE_VLAN || etype == ETHERTYPE_QINQ) &&
		    guard++ < 4) {
			off += 4;			/* TPID + TCI */
			if (off + 2 > caplen)
				return false;
			etype = rd16(pkt + off);
		}
		off += 2;				/* the type field itself */
		if (off > caplen)
			return false;
		if (etype == ETHERTYPE_PPPOE) {
			/* PPPoE session: 6 byte header + 2 byte PPP protocol */
			if (off + 8 > caplen)
				return false;
			uint16_t plen = rd16(pkt + off + 4);
			uint16_t pid = rd16(pkt + off + 6);
			off += 8;
			if (pid != PPP_IP6)
				return false;
			size_t avail = caplen - off;
			if (plen >= 2 && (size_t)(plen - 2) < avail)
				caplen = off + (size_t)(plen - 2);
			have_ethertype = true;
			etype = ETHERTYPE_IPV6;
			break;
		}
		have_ethertype = true;
		break;
	}
	case DLT_PPP_ETHER: {
		/* PPPoE session: 6 byte header + 2 byte PPP protocol number */
		if (caplen < 8)
			return false;
		uint16_t plen = rd16(pkt + 4);
		uint16_t pid = rd16(pkt + 6);
		if (pid != PPP_IP6)
			return false;
		off = 8;
		if (plen >= 2 && (size_t)(plen - 2) < caplen - off)
			caplen = off + (size_t)(plen - 2);
		have_ethertype = true;
		etype = ETHERTYPE_IPV6;
		break;
	}
	case DLT_PPP: {
		if (caplen < 2)
			return false;
		if (pkt[0] & 0x80) {
			/* Protocol Field Compression: locate IPv6 instead. */
			if (!guess_ip6_offset(pkt, caplen, off))
				return false;
			have_ethertype = true;
			etype = ETHERTYPE_IPV6;
			break;
		}
		uint16_t pid = rd16(pkt);
		off = 2;
		if (pid != PPP_IP6)
			return false;
		have_ethertype = true;
		etype = ETHERTYPE_IPV6;
		break;
	}
	case DLT_LINUX_SLL: {
		if (caplen < 16)
			return false;
		etype = rd16(pkt + 14);
		off = 16;
		have_ethertype = true;
		break;
	}
	case DLT_LINUX_SLL2: {
		if (caplen < 20)
			return false;
		etype = rd16(pkt + 0);
		off = 20;
		have_ethertype = true;
		break;
	}
	case DLT_RAW:
		off = 0;
		break;
	default:
		if (!guess_ip6_offset(pkt, caplen, off))
			return false;
		have_ethertype = true;
		etype = ETHERTYPE_IPV6;
		break;
	}

	if (have_ethertype && etype != ETHERTYPE_IPV6)
		return false;
	if (off >= caplen)
		return false;
	return parse_ip6_udp(pkt + off, caplen - off, o);
}

} /* namespace wm */
