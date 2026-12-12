/* log.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "log.h"

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <syslog.h>
#include <time.h>

namespace wm {

static std::mutex g_mtx;
static bool g_inited = false;
static bool g_foreground = false;
static bool g_debug = false;
static int g_facility = LOG_DAEMON;
static std::string g_logfile;
static FILE *g_fp = nullptr;
static std::string g_ident = "wan6mon";

static int
facility_from_name(const std::string &name)
{
	static const struct {
		const char *name;
		int fac;
	} facs[] = {
		{ "kern", LOG_KERN }, { "user", LOG_USER },
		{ "mail", LOG_MAIL },  { "daemon", LOG_DAEMON },
		{ "auth", LOG_AUTH },  { "lpr", LOG_LPR },
		{ "news", LOG_NEWS },  { "uucp", LOG_UUCP },
		{ "cron", LOG_CRON },  { "local0", LOG_LOCAL0 },
		{ "local1", LOG_LOCAL1 }, { "local2", LOG_LOCAL2 },
		{ "local3", LOG_LOCAL3 }, { "local4", LOG_LOCAL4 },
		{ "local5", LOG_LOCAL5 }, { "local6", LOG_LOCAL6 },
		{ "local7", LOG_LOCAL7 }, { nullptr, 0 }
	};
	for (int i = 0; facs[i].name; i++)
		if (name == facs[i].name)
			return facs[i].fac;
	return LOG_DAEMON;
}

static const char *
level_name(Level l)
{
	switch (l) {
	case Level::Debug: return "debug";
	case Level::Info:  return "info";
	case Level::Warn:  return "warn";
	case Level::Error: break;
	}
	return "error";
}

static int
level_prio(Level l)
{
	switch (l) {
	case Level::Debug: return LOG_DEBUG;
	case Level::Info:  return LOG_INFO;
	case Level::Warn:  return LOG_WARNING;
	case Level::Error: break;
	}
	return LOG_ERR;
}

void
log_init(const std::string &ident, bool foreground, bool debug,
    const std::string &facility, const std::string &logfile)
{
	std::lock_guard<std::mutex> lk(g_mtx);
	g_ident = ident.empty() ? std::string("wan6mon") : ident;
	g_foreground = foreground;
	g_debug = debug;
	g_facility = facility_from_name(facility);
	g_logfile = logfile;
	openlog(g_ident.c_str(), LOG_PID, g_facility);
	g_inited = true;
	if (!g_logfile.empty()) {
		g_fp = fopen(g_logfile.c_str(), "ae");
		if (g_fp == nullptr)
			syslog(LOG_WARNING,
			    "cannot open log file %s: %s (syslog only)",
			    g_logfile.c_str(), strerror(errno));
	}
}

void
log_reopen()
{
	std::lock_guard<std::mutex> lk(g_mtx);
	if (g_logfile.empty())
		return;
	FILE *fp = fopen(g_logfile.c_str(), "ae");
	if (fp != nullptr) {
		if (g_fp != nullptr)
			fclose(g_fp);
		g_fp = fp;
	}
}

void
log_close()
{
	std::lock_guard<std::mutex> lk(g_mtx);
	if (g_fp != nullptr) {
		fclose(g_fp);
		g_fp = nullptr;
	}
	if (g_inited) {
		closelog();
		g_inited = false;
	}
}

void
log_set_debug(bool on)
{
	std::lock_guard<std::mutex> lk(g_mtx);
	g_debug = on;
}

void
log_msg(Level lvl, const char *fmt, ...)
{
	if (lvl == Level::Debug && !g_debug)
		return;

	char body[2048];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(body, sizeof(body), fmt, ap);
	va_end(ap);

	std::lock_guard<std::mutex> lk(g_mtx);
	if (g_inited)
		syslog(level_prio(lvl), "%s", body);

	if (!g_foreground && g_fp == nullptr)
		return;

	struct timespec ts;
	clock_gettime(CLOCK_REALTIME, &ts);
	struct tm tm;
	char stamp[40];
	localtime_r(&ts.tv_sec, &tm);
	strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &tm);

	char line[2300];
	int n = snprintf(line, sizeof(line), "%s.%03ld [%-5s] %s\n", stamp,
	    ts.tv_nsec / 1000000, level_name(lvl), body);
	if (n < 0)
		return;
	if (g_fp != nullptr) {
		fwrite(line, 1, (size_t)n, g_fp);
		fflush(g_fp);
	}
	if (g_foreground)
		fwrite(line, 1, (size_t)n, stderr);
}

} /* namespace wm */
