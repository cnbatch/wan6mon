/* log.h - syslog + stderr/file logging
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <string>

namespace wm {

enum class Level { Debug = 0, Info, Warn, Error };

/* foreground: also write to stderr; facility: "daemon", "local0", ... */
void log_init(const std::string &ident, bool foreground, bool debug,
    const std::string &facility, const std::string &logfile);
void log_close();
void log_set_debug(bool on);
/* Called after SIGHUP so a rotated --log-file is re-opened. */
void log_reopen();
void log_msg(Level lvl, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

} /* namespace wm */

#define LOGD(...) ::wm::log_msg(::wm::Level::Debug, __VA_ARGS__)
#define LOGI(...) ::wm::log_msg(::wm::Level::Info, __VA_ARGS__)
#define LOGW(...) ::wm::log_msg(::wm::Level::Warn, __VA_ARGS__)
#define LOGE(...) ::wm::log_msg(::wm::Level::Error, __VA_ARGS__)
