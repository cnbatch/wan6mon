/* strutil.h - small string helpers shared by wan6mon
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

namespace wm {

inline std::string trim(const std::string &s)
{
	size_t b = 0, e = s.size();
	while (b < e && std::isspace((unsigned char)s[b]))
		b++;
	while (e > b && std::isspace((unsigned char)s[e - 1]))
		e--;
	return s.substr(b, e - b);
}

inline std::string to_lower(std::string s)
{
	for (char &c : s)
		c = (char)std::tolower((unsigned char)c);
	return s;
}

/* Split on any character from `seps`, dropping empty fields. */
inline std::vector<std::string> split(const std::string &s, const char *seps,
    bool keep_empty = false)
{
	std::vector<std::string> out;
	std::string cur;
	for (char c : s) {
		if (std::strchr(seps, c) != nullptr) {
			if (!cur.empty() || keep_empty)
				out.push_back(cur);
			cur.clear();
		} else
			cur.push_back(c);
	}
	if (!cur.empty() || keep_empty)
		out.push_back(cur);
	return out;
}

inline std::vector<std::string> split_commas(const std::string &s)
{
	std::vector<std::string> out;
	for (const auto &p : split(s, ",")) {
		std::string t = trim(p);
		if (!t.empty())
			out.push_back(t);
	}
	return out;
}

/* Command lists ("cmd1 ; cmd2") allow embedded commas, so they split on ';'. */
inline std::vector<std::string> split_cmds(const std::string &s)
{
	std::vector<std::string> out;
	for (const auto &p : split(s, ";")) {
		std::string t = trim(p);
		if (!t.empty())
			out.push_back(t);
	}
	return out;
}

inline bool starts_with(const std::string &s, const std::string &p)
{
	return s.size() >= p.size() && memcmp(s.data(), p.data(), p.size()) == 0;
}

inline bool ends_with(const std::string &s, const std::string &p)
{
	return s.size() >= p.size() &&
	    memcmp(s.data() + s.size() - p.size(), p.data(), p.size()) == 0;
}

inline bool iequals(const std::string &a, const std::string &b)
{
	return to_lower(a) == to_lower(b);
}

inline bool in_list(const std::vector<std::string> &v, const std::string &s)
{
	return std::find(v.begin(), v.end(), s) != v.end();
}

/* true / 1 / yes / on  and  false / 0 / no / off */
inline bool parse_bool(const std::string &s, bool *ok = nullptr)
{
	std::string v = to_lower(trim(s));
	if (v == "1" || v == "true" || v == "yes" || v == "on") {
		if (ok)
			*ok = true;
		return true;
	}
	if (v == "0" || v == "false" || v == "no" || v == "off") {
		if (ok)
			*ok = true;
		return false;
	}
	if (ok)
		*ok = false;
	return false;
}

inline long parse_long(const std::string &s, bool *ok = nullptr)
{
	errno = 0;
	char *end = nullptr;
	long v = std::strtol(s.c_str(), &end, 10);
	bool good = ok != nullptr;
	if (errno != 0 || end == nullptr || *end != '\0' || end == s.c_str())
		good = false;
	if (ok)
		*ok = good;
	return v;
}

template <typename T>
inline std::string str_join(const std::vector<T> &v, const char *sep = ", ")
{
	std::string out;
	for (size_t i = 0; i < v.size(); i++) {
		if (i)
			out += sep;
		std::ostringstream os;
		os << v[i];
		out += os.str();
	}
	return out;
}

inline std::string format(const char *fmt, ...)
	__attribute__((format(printf, 1, 2)));

inline std::string format(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	va_start(ap, fmt);
	int n = vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	if (n < 0)
		return std::string();
	if ((size_t)n < sizeof(buf))
		return std::string(buf, (size_t)n);
	std::vector<char> big((size_t)n + 1);
	va_start(ap, fmt);
	vsnprintf(big.data(), big.size(), fmt, ap);
	va_end(ap);
	return std::string(big.data());
}

/* Strip an unquoted '#' comment: only when it starts the line or follows
 * whitespace, so that filters like "udp[port:1]&0xff != 0" survive. */
inline std::string strip_comment(const std::string &line)
{
	for (size_t i = 0; i < line.size(); i++) {
		if (line[i] != '#')
			continue;
		if (i == 0 || std::isspace((unsigned char)line[i - 1]))
			return line.substr(0, i);
	}
	return line;
}

} /* namespace wm */
