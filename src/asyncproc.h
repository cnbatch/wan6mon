/* asyncproc.h - run child processes without blocking the event loop
 *
 * Used for `configctl interface reconfigure wan` and for the optional
 * notify command.  The child is its own process group, so a stuck configctl
 * can be terminated completely after configctl_timeout.
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <functional>
#include <string>
#include <sys/types.h>
#include <vector>

namespace wm {

class AsyncProc {
public:
	struct Result {
		bool started = false;
		bool exited = false;
		bool timed_out = false;
		int exit_code = -1;
		int term_signal = 0;
		double elapsed = 0;
	};

	AsyncProc() = default;
	~AsyncProc();
	AsyncProc(const AsyncProc &) = delete;
	AsyncProc &operator=(const AsyncProc &) = delete;
	AsyncProc(AsyncProc &&o) noexcept { swap(o); }
	AsyncProc &operator=(AsyncProc &&o) noexcept
	{
		if (this != &o) {
			finish_hard();
			swap(o);
		}
		return *this;
	}

	bool start(const std::string &shell_cmd,
	    const std::vector<std::string> &env, int timeout_sec,
	    const std::string &label, std::string &err);

	bool running() const { return pid_ > 0 && !res_.exited; }
	bool busy() const { return pid_ > 0; }
	const Result &result() const { return res_; }
	const std::string &label() const { return label_; }
	const std::string &command() const { return cmd_; }
	/* Read end of the child's stdout/stderr, or -1. */
	int fd() const { return fd_; }
	/* Next moment the loop should wake up for this child (0 = none). */
	double deadline(double now) const;

	/* Event-loop hooks. */
	void pump(const std::function<void(const std::string &)> &on_line);
	void tick();
	void terminate(const std::string &why);
	void reset();

private:
	void swap(AsyncProc &o) noexcept;
	void finish_hard();
	void reap_if_done();
	void drain(const std::function<void(const std::string &)> &on_line);

	pid_t pid_ = -1;
	int fd_ = -1;
	std::string label_, cmd_;
	Result res_;
	double started_ = 0, deadline_ = 0, kill_at_ = 0, reap_at_ = 0;
	bool term_sent_ = false, io_eof_ = false;
	std::string leftover_;
};

} /* namespace wm */
