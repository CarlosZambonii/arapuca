// The running camera behind the Telnet persona.
//
// A bot that reaches a shell on port 23 looks at what runs before it acts:
// ps for a rival bot or the vendor's DVR process, free and df for room to
// drop a binary, uptime and netstat to judge whether the device is real.
// Each of those reads one process table and one set of /proc files here,
// so they agree with each other and with what the session itself does.
#pragma once

#include <arapuca/ssh/shell.hpp>

namespace arapuca::telnet {

/// Make the session one more login on the camera: the shell's pid, the
/// /proc/<pid> entries of every process, and the clock that moves
/// /proc/uptime and /proc/loadavg before each command.
void start_device_session(ssh::ShellContext& context);

/// ps, top, free, df, uptime, date, who, ifconfig, ip and netstat as the
/// camera's BusyBox 1.19.4 prints them.
void add_device_programs(ssh::CommandRegistry& registry);

/// rmdir, du, find, mount, init and telnetd: the applets that walk the
/// camera's files and mounts, and the daemons its boot starts.
void add_device_applets(ssh::CommandRegistry& registry);

}  // namespace arapuca::telnet
