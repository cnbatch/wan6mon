/* asyncproc.cpp
 *
 * SPDX-License-Identifier: ISC
 */
#include "asyncproc.h"
#include "clock.h"
#include "log.h"
#include "strutil.h"

#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

namespace wm {

AsyncProc::~AsyncProc()
{
	finish_hard();
}

void
AsyncProc::swap(AsyncProc &o) noexcept
{
	std::swap(pid_, o.pid_);
	std::swap(fd_, o.fd_);
	label_.swap(o.label_);
	cmd_.swap(o.cmd_);
	std::swap(res_, o.res_);
	std::swap(started_, o.started_);
	std::swap(deadline_, o.deadline_);
	std::swap(kill_at_, o.kill_at_);
	std::swap(reap_at_, o.reap_at_);
	std::swap(term_sent_, o.term_sent_);
	std::swap(io_eof_, o.io_eof_);
	leftover_.swap(o.leftover_);
}

bool
AsyncProc::start(const std::string &shell_cmd, const std::vector<std::string> &env,
    int timeout_sec, const std::string &label, std::string &err)
{
	if (busy()) {
		err = format("%s: another command is still running",
		    label.c_str());
		return false;
	}
	res_ = Result();
	leftover_.clear();
	io_eof_ = false;
	term_sent_ = false;
	kill_at_ = reap_at_ = 0;
	label_ = label;
	cmd_ = shell_cmd;

	int fds[2];
	if (pipe2(fds, O_NONBLOCK) != 0) {
		err = format("pipe2: %s", strerror(errno));
		return false;
	}
	pid_t pid = fork();
	if (pid < 0) {
		err = format("fork: %s", strerror(errno));
		close(fds[0]);
		close(fds[1]);
		return false;
	}
	if (pid == 0) {
		/* child */
		setpgid(0, 0);
		if (dup2(fds[1], STDOUT_FILENO) < 0)
			_exit(127);
		if (dup2(fds[1], STDERR_FILENO) < 0)
			_exit(127);
		int dn = open("/dev/null", O_RDONLY);
		if (dn >= 0) {
			dup2(dn, STDIN_FILENO);
			if (dn > 2)
				close(dn);
		}
		if (fds[0] > 2)
			close(fds[0]);
		if (fds[1] > 2)
			close(fds[1]);
		for (const auto &kv : env) {
			size_t eq = kv.find('=');
			if (eq == std::string::npos)
				continue;
			setenv(kv.substr(0, eq).c_str(),
			    kv.substr(eq + 1).c_str(), 1);
		}
		execl("/bin/sh", "sh", "-c", shell_cmd.c_str(), (char *)nullptr);
		_exit(127);
	}

	close(fds[1]);
	fd_ = fds[0];
	pid_ = pid;
	setpgid(pid, 0);	/* harmless race, both sides do it */
	started_ = now_mono();
	deadline_ = timeout_sec > 0 ? started_ + (double)timeout_sec : 0;
	res_.started = true;
	return true;
}

void
AsyncProc::drain(const std::function<void(const std::string &)> &on_line)
{
	char buf[8192];
	for (int i = 0; i < 32 && fd_ >= 0; i++) {
		ssize_t n = read(fd_, buf, sizeof(buf));
		if (n > 0) {
			leftover_.append(buf, (size_t)n);
			size_t pos;
			while ((pos = leftover_.find('\n')) != std::string::npos) {
				std::string line = leftover_.substr(0, pos);
				leftover_.erase(0, pos + 1);
				if (!line.empty() && line.back() == '\r')
					line.pop_back();
				if (on_line)
					on_line(line);
			}
			if (leftover_.size() > 64 * 1024)
				leftover_.erase(0, leftover_.size() - 8192);
			continue;
		}
		if (n == 0) {
			io_eof_ = true;
			close(fd_);
			fd_ = -1;
			break;
		}
		if (errno == EINTR)
			continue;
		if (errno == EAGAIN || errno == EWOULDBLOCK)
			break;
		io_eof_ = true;
		close(fd_);
		fd_ = -1;
		break;
	}
	if (io_eof_ && !leftover_.empty()) {
		if (on_line)
			on_line(leftover_);
		leftover_.clear();
	}
}

void
AsyncProc::reap_if_done()
{
	if (pid_ <= 0 || res_.exited)
		return;
	int status = 0;
	pid_t r = waitpid(pid_, &status, WNOHANG);
	if (r == 0)
		return;
	if (r < 0) {
		if (errno == ECHILD) {
			res_.exited = true;
			res_.exit_code = -1;
			pid_ = -1;
			return;
		}
		if (errno == EINTR)
			return;
		res_.exited = true;
		pid_ = -1;
		return;
	}
	res_.exited = true;
	res_.elapsed = now_mono() - started_;
	if (WIFEXITED(status))
		res_.exit_code = WEXITSTATUS(status);
	else if (WIFSIGNALED(status))
		res_.term_signal = WTERMSIG(status);
	pid_ = -1;
}

void
AsyncProc::pump(const std::function<void(const std::string &)> &on_line)
{
	drain(on_line);
	reap_if_done();
}

void
AsyncProc::tick()
{
	if (pid_ <= 0 && fd_ < 0)
		return;
	double now = now_mono();
	reap_if_done();

	if (res_.exited) {
		/* Give grandchildren a moment to close the pipe so we do not
		 * lose their last lines, then stop watching it. */
		if (fd_ >= 0) {
			if (reap_at_ == 0)
				reap_at_ = now + 0.3;
			else if (now >= reap_at_) {
				close(fd_);
				fd_ = -1;
			}
		}
		return;
	}
	if (pid_ <= 0)
		return;

	if (deadline_ > 0 && now > deadline_ && !term_sent_) {
		term_sent_ = true;
		res_.timed_out = true;
		LOGW("%s (%s) did not finish in time, sending SIGTERM",
		    label_.c_str(), cmd_.c_str());
		kill(-pid_, SIGTERM);
		kill_at_ = now + 8.0;
		return;
	}
	if (term_sent_ && kill_at_ > 0 && now > kill_at_) {
		LOGW("%s (%s) ignored SIGTERM, sending SIGKILL",
		    label_.c_str(), cmd_.c_str());
		kill(-pid_, SIGKILL);
		kill_at_ = now + 30.0;
	}
}

double
AsyncProc::deadline(double now) const
{
	double best = 0;
	auto consider = [&best](double v) {
		if (v > 0 && (best == 0 || v < best))
			best = v;
	};
	if (!res_.exited)
		consider(deadline_);
	consider(kill_at_);
	if (res_.exited && fd_ >= 0)
		consider(reap_at_ == 0 ? now + 0.2 : reap_at_);
	return best;
}

void
AsyncProc::terminate(const std::string &why)
{
	if (pid_ <= 0 || res_.exited)
		return;
	LOGI("terminating %s (%s): %s", label_.c_str(), cmd_.c_str(),
	    why.c_str());
	term_sent_ = true;
	if (kill_at_ == 0)
		kill_at_ = now_mono() + 6.0;
	kill(-pid_, SIGTERM);
}

void
AsyncProc::reset()
{
	finish_hard();
	pid_ = -1;
	fd_ = -1;
	label_.clear();
	cmd_.clear();
	res_ = Result();
	started_ = deadline_ = kill_at_ = reap_at_ = 0;
	term_sent_ = io_eof_ = false;
	leftover_.clear();
}

void
AsyncProc::finish_hard()
{
	if (pid_ > 0 && !res_.exited) {
		kill(-pid_, SIGKILL);
		int status = 0;
		for (int i = 0; i < 20; i++) {
			pid_t r = waitpid(pid_, &status, WNOHANG);
			if (r != 0)
				break;
			/* very short bounded wait, only on shutdown */
			struct timespec ts { 0, 20 * 1000 * 1000 };
			nanosleep(&ts, nullptr);
		}
		waitpid(pid_, &status, 0);
	}
	if (fd_ >= 0) {
		close(fd_);
		fd_ = -1;
	}
}

} /* namespace wm */
