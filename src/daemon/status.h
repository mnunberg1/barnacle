/* SPDX-License-Identifier: GPL-2.0 */
#pragma once

#include <cstdint>
#include <string>

namespace bncl::daemon {

class Daemon;

/** What the daemon reports about itself, its agents and statements: `status` and `procs`. */
class DaemonStatus {
public:
    /** Sample the daemon's CPU use. Called once a second. */
    void
    sample_cpu();

    /**
     * @param dm the daemon
     * @param out filled with the `status` reply
     */
    void
    status(Daemon& dm, std::string& out);

    /**
     * @param dm the daemon
     * @param out filled with one line per process the monitor matches or an
     *            agent runs in: its pid, state (attached, detached or
     *            unattached), host and command line
     */
    void
    procs(Daemon& dm, std::string& out);

private:
    /** The daemon's CPU time at the last sample, in clock ticks. */
    uint64_t cpu_ticks = 0;
    /** Monotonic time of the last sample, in ms. */
    uint64_t cpu_ms = 0;
    /** CPU use between the last two samples, in percent of one CPU. */
    double cpu_pct = 0;
};

} // namespace bncl::daemon
