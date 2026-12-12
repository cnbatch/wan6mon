/* clock.h - monotonic clock helper
 *
 * SPDX-License-Identifier: ISC
 */
#pragma once

#include <sys/time.h>
#include <time.h>

namespace wm {

/* Seconds since an arbitrary boot-relative origin; safe for timeouts. */
inline double
now_mono()
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

inline double
timeval_to_sec(const struct timeval &tv)
{
	return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

/* Milliseconds to pass to poll(2) for `deadline` (0 == no deadline).
 * Clamped to a 20 ms floor so an overdue deadline can never turn the event
 * loop into a busy wait. */
inline int
poll_timeout(double deadline, double now, int max_ms = 1000)
{
	int t = max_ms;
	if (deadline > 0) {
		double d = (deadline - now) * 1000.0;
		if (d < 20)
			d = 20;
		if (d < t)
			t = (int)d;
	}
	return t;
}

} /* namespace wm */
