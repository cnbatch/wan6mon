/* dhcpv6.h - minimal DHCPv6 (RFC 8415) message decoder
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace wm {

enum Dhcp6Type : uint8_t {
	D6_SOLICIT = 1,
	D6_ADVERTISE = 2,
	D6_REQUEST = 3,
	D6_CONFIRM = 4,
	D6_RENEW = 5,
	D6_REBIND = 6,
	D6_REPLY = 7,
	D6_RELEASE = 8,
	D6_DECLINE = 9,
	D6_RECONFIGURE = 10,
	D6_INFO_REQUEST = 11,
	D6_RELAY_FORW = 12,
	D6_RELAY_REPLY = 13
};

/* Option numbers we care about (RFC 8415 section 21). */
enum Dhcp6Opt : uint16_t {
	D6OPT_CLIENT_ID = 1,
	D6OPT_SERVER_ID = 2,
	D6OPT_IA_NA = 3,
	D6OPT_IA_ADDR = 5,
	D6OPT_ORO = 6,
	D6OPT_ELAPSED_TIME = 8,
	D6OPT_STATUS_CODE = 13,
	D6OPT_RAPID_COMMIT = 14,
	D6OPT_VENDOR_OPTS = 17,
	D6OPT_IA_PD = 25,
	D6OPT_IA_PD_PREFIX = 26
};

const char *d6_type_name(uint8_t t);
const char *d6_status_name(uint16_t code);
/* Client-sent message types (dst port 547). */
bool d6_type_from_client(uint8_t t);

struct D6Prefix {
	std::string prefix;
	unsigned plen = 0;
	uint32_t pltime = 0, vltime = 0;
	int status = -1;		/* -1: no status option == Success */
	bool usable() const { return status <= 0 && plen > 0; }
	std::string text() const;
};

struct D6Addr {
	std::string addr;
	uint32_t pltime = 0, vltime = 0;
	int status = -1;
	bool usable() const { return status <= 0 && !addr.empty(); }
};

struct D6Ia {
	uint16_t type = 0;		/* D6OPT_IA_NA or D6OPT_IA_PD */
	uint32_t iaid = 0;
	uint32_t t1 = 0, t2 = 0;
	int status = -1;
	std::string status_text;
	std::vector<D6Addr> addrs;
	std::vector<D6Prefix> prefixes;

	bool has_usable_prefix() const;
	bool has_usable_addr() const;
};

struct Dhcp6Msg {
	bool parsed = false;
	uint8_t msg_type = 0;
	uint32_t xid = 0;
	std::string msg_name;
	bool from_client = false;
	bool has_ia_na = false;
	bool has_ia_pd = false;
	int elapsed_ms = -1;
	bool rapid_commit = false;
	int status = -1;
	std::string status_text;
	std::vector<D6Ia> ias;
	std::string client_id;		/* hex */
	std::string server_id;		/* hex */

	bool has_usable_prefix() const;
	bool has_usable_address() const;
	/* A server answer that actually hands out an address or a prefix:
	 * this is the "真正的IPv6地址分配packet" the manual procedure looks for. */
	bool assignment() const;
	std::string prefixes_text() const;
	std::string summary() const;	/* one log line */
};

bool parse_dhcp6(const uint8_t *data, size_t len, Dhcp6Msg &out);

/* ---- link/network layer ------------------------------------------------- */
struct UdpPacket {
	bool parsed = false;
	std::string src, dst;
	uint16_t sport = 0, dport = 0;
	const uint8_t *payload = nullptr;
	size_t plen = 0;
	int family = 0;
};

/* Decodes one pcap packet (given the pcap_datalink() value) down to a UDP
 * datagram.  Handles DLT_NULL/LOOP, EN10MB (+VLAN), PPP-over-Ethernet,
 * DLT_RAW, DLT_PPP and Linux SLL/SLL2. */
bool decode_udp(const uint8_t *pkt, size_t caplen, int dlt, UdpPacket &out);

} /* namespace wm */
