#include <arapuca/telnet/busybox.hpp>
#include <arapuca/telnet/device.hpp>

#include <algorithm>
#include <array>
#include <string>
#include <string_view>
#include <vector>

namespace arapuca::telnet {

using ssh::CommandOutcome;
using ssh::CommandRegistry;
using ssh::ShellContext;

namespace {

std::string basename_of(std::string_view path) {
    const auto slash = path.find_last_of('/');
    return slash == std::string_view::npos ? std::string(path)
                                           : std::string(path.substr(slash + 1));
}

bool is_flag(const std::string& token) {
    return token.size() >= 2 && token[0] == '-';
}

/// The applets this firmware's BusyBox was built with, in the order
/// `busybox --list` gives them. Each one answers in the fake shell.
constexpr std::array<std::string_view, 69> kApplets = {
    "[",         "[[",     "ash",      "awk",   "basename", "cat",   "chattr", "chmod",   "chown",
    "clear",     "cp",     "crontab",  "cut",   "date",     "dd",    "df",     "dirname", "du",
    "echo",      "egrep",  "env",      "expr",  "false",    "fgrep", "find",   "free",    "ftpget",
    "grep",      "head",   "hostname", "id",    "ifconfig", "init",  "ip",     "kill",    "ln",
    "ls",        "lsattr", "md5sum",   "mkdir", "mount",    "mv",    "nc",     "netstat", "ping",
    "printenv",  "printf", "ps",       "pwd",   "rm",       "rmdir", "sed",    "seq",     "sh",
    "sha256sum", "sleep",  "sort",     "stat",  "su",       "tail",  "tar",    "tee",     "telnetd",
    "test",      "tftp",   "top",      "touch", "tr",       "true"};
constexpr std::array<std::string_view, 10> kMoreApplets = {
    "tty", "uname", "uniq", "uptime", "wc", "wget", "which", "who", "whoami", "yes"};

/// Where `make install` put each applet's link, as `busybox --list-full`
/// prints it. The links in config/telnet_filesystem.yaml are the same, and a
/// test holds the two together.
std::string_view install_dir(std::string_view applet) {
    static constexpr std::array<std::string_view, 3> kSbin = {"ifconfig", "init", "ip"};
    static constexpr std::array<std::string_view, 35> kUsrBin = {
        "awk",       "basename", "clear",  "crontab", "cut",   "dirname", "du",     "find",   "env",
        "expr",      "free",     "ftpget", "head",    "id",    "md5sum",  "nc",     "printf", "seq",
        "sha256sum", "sort",     "stat",   "tail",    "tee",   "tftp",    "top",    "tr",     "tty",
        "uniq",      "uptime",   "wc",     "wget",    "which", "who",     "whoami", "yes"};
    if (std::ranges::find(kSbin, applet) != kSbin.end()) {
        return "sbin/";
    }
    if (std::ranges::find(kUsrBin, applet) != kUsrBin.end()) {
        return "usr/bin/";
    }
    if (applet == "telnetd") {
        return "usr/sbin/";
    }
    return "bin/";
}

/// What `busybox` with no applet prints: the banner, the usage, and the
/// applets wrapped at 80 columns as BusyBox 1.19 wraps them.
std::string busybox_help() {
    std::string text =
        "BusyBox v1.19.4 (2018-11-15 13:19:42 CST) multi-call binary.\n"
        "Copyright (C) 1998-2011 Erik Andersen, Rob Landley, Denys Vlasenko\n"
        "and others. Licensed under GPLv2.\n"
        "See source distribution for full notice.\n"
        "\n"
        "Usage: busybox [function] [arguments]...\n"
        "   or: busybox --list[-full]\n"
        "   or: function [arguments]...\n"
        "\n"
        "\tBusyBox is a multi-call binary that combines many common Unix\n"
        "\tutilities into a single executable.  Most people will create a\n"
        "\tlink to busybox for each function they wish to use and BusyBox\n"
        "\twill act like whatever it was invoked as.\n"
        "\n"
        "Currently defined functions:\n";
    constexpr int kWidth = 80;
    int column = 0;
    const auto add = [&](std::string_view name) {
        const int length = static_cast<int>(name.size()) + 2;
        if (column >= kWidth - length) {
            text += ",\n";
            column = 0;
        }
        text += column == 0 ? "\t" : ", ";
        text += name;
        column += length;
    };
    for (const auto name : kApplets) {
        add(name);
    }
    for (const auto name : kMoreApplets) {
        add(name);
    }
    text += "\n\n";
    return text;
}

// The Mirai fingerprint. A bot runs `/bin/busybox <TOKEN>` with a random token
// and reads the stream back for "<TOKEN>: applet not found", which is how a
// real BusyBox answers an applet it does not have. Getting this wrong is the
// single most likely way a bot decides the host is a decoy and leaves.
CommandOutcome cmd_busybox(ShellContext& /*context*/, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    if (argv.size() < 2 || argv[1] == "--help") {
        outcome.output = busybox_help();  // BusyBox sends its help to stdout
        return outcome;
    }
    if (argv[1] == "--list" || argv[1] == "--list-full") {
        const bool full = argv[1] == "--list-full";
        const auto add = [&](std::string_view name) {
            if (full) {
                outcome.output += install_dir(name);
            }
            outcome.output += name;
            outcome.output += '\n';
        };
        for (const auto name : kApplets) {
            add(name);
        }
        for (const auto name : kMoreApplets) {
            add(name);
        }
        return outcome;
    }
    // On standard error, as BusyBox 1.36 writes it. A terminal shows both
    // streams, so the Mirai probe reads it either way; `2>/dev/null` hides
    // it, as on a real device.
    const std::string& applet = argv[1];
    outcome.error = applet + ": applet not found\n";
    outcome.status = 127;
    return outcome;
}

// tftp -g -r <file> <host>, the other way Mirai pulls its payload. The scheme
// is not in the arguments, so the host and file are stitched into a tftp URL
// and handed to the same capture path wget uses.
CommandOutcome cmd_tftp(ShellContext& context, const std::vector<std::string>& argv) {
    // tftp [OPTIONS] HOST [PORT]: -r and -l name the remote and local files,
    // -b takes a block size, and HOST is the first operand, not the last.
    CommandOutcome outcome;
    std::string remote;
    std::string local;
    std::string host;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& token = argv[i];
        if ((token == "-r" || token == "-l" || token == "-b") && i + 1 < argv.size()) {
            const std::string& value = argv[++i];
            if (token == "-r") {
                remote = value;
            } else if (token == "-l") {
                local = value;
            }
        } else if (is_flag(token)) {
            continue;
        } else if (host.empty()) {
            host = token;
        }
    }
    if (!host.empty() && !remote.empty()) {
        const std::string url = "tftp://" + host + "/" + remote;
        outcome.urls.push_back(url);
        (void)context.create_file(context.resolve(local.empty() ? basename_of(remote) : local),
                                  ssh::staged_download_body(url));
    }
    return outcome;
}

// ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE. -u, -p and -P take a
// value (user, password, port), which is not an operand.
CommandOutcome cmd_ftpget(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    std::vector<std::string> operands;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const std::string& token = argv[i];
        if (token == "-u" || token == "-p" || token == "-P") {
            ++i;
        } else if (!is_flag(token)) {
            operands.push_back(token);
        }
    }
    if (operands.size() >= 2) {
        const std::string& host = operands[0];
        const std::string& remote = operands.back();
        const std::string local = operands.size() >= 3 ? operands[1] : basename_of(remote);
        const std::string url = "ftp://" + host + "/" + remote;
        outcome.urls.push_back(url);
        (void)context.create_file(context.resolve(local), ssh::staged_download_body(url));
    }
    return outcome;
}

bool executable_file(const ShellContext& context, const std::string& path) {
    const auto resolved = ssh::Vfs::resolve(context.cwd, path);
    const ssh::VfsNode* node = resolved ? context.vfs.find(*resolved) : nullptr;
    return node != nullptr && !node->is_directory && node->mode.size() >= 10 &&
           (node->mode[3] == 'x' || node->mode[6] == 'x' || node->mode[9] == 'x');
}

// which [-a] COMMAND..., walking $PATH through the device's own files, so it
// finds exactly what the shell would run and nothing of the Ubuntu host.
CommandOutcome cmd_which(ShellContext& context, const std::vector<std::string>& argv) {
    CommandOutcome outcome;
    bool all = false;
    std::size_t i = 1;
    for (; i < argv.size() && argv[i] == "-a"; ++i) {
        all = true;
    }
    const auto path = context.env.find("PATH");
    // With no $PATH, BusyBox searches its own default.
    const std::string dirs =
        path == context.env.end() ? std::string("/sbin:/usr/sbin:/bin:/usr/bin") : path->second;
    for (; i < argv.size(); ++i) {
        const std::string& name = argv[i];
        bool found = false;
        if (name.find('/') != std::string::npos) {
            found = executable_file(context, name);
            if (found) {
                outcome.output += name + "\n";
            }
        } else {
            std::size_t start = 0;
            while (start <= dirs.size() && (all || !found)) {
                const std::size_t colon = std::min(dirs.find(':', start), dirs.size());
                const std::string dir = dirs.substr(start, colon - start);
                std::string candidate = dir.empty() ? std::string(".") : dir;
                candidate += "/";
                candidate += name;
                if (executable_file(context, candidate)) {
                    outcome.output += candidate + "\n";
                    found = true;
                }
                start = colon + 1;
            }
        }
        if (!found) {
            outcome.status = 1;
        }
    }
    return outcome;
}

// Report the same device identity in each supported uname form.
CommandOutcome cmd_uname(ShellContext& context, const std::vector<std::string>& argv) {
    constexpr std::string_view kFields = "snrvmo";
    constexpr std::string_view kVersion = "#1 Thu Nov 15 13:02:17 CST 2018";
    const std::array<std::string_view, kFields.size()> values = {
        "Linux",
        context.hostname,
        "3.4.35",
        kVersion,
        "armv5tejl",
        "GNU/Linux",
    };

    std::string selected;
    for (std::size_t i = 1; i < argv.size(); ++i) {
        const auto& option = argv[i];
        if (!is_flag(option) || option.find_first_not_of("asnrvmop", 1) != std::string::npos) {
            CommandOutcome outcome;
            outcome.status = 1;
            outcome.output = "Usage: uname [-amnrsvpo]\n";
            return outcome;
        }
        selected.append(option.substr(1));
    }
    if (selected.empty()) {
        selected = "s";
    }
    if (selected.find('a') != std::string::npos) {
        selected = kFields;
    }

    CommandOutcome outcome;
    for (std::size_t i = 0; i < kFields.size(); ++i) {
        if (selected.find(kFields[i]) != std::string::npos ||
            (kFields[i] == 'm' && selected.find('p') != std::string::npos)) {
            if (!outcome.output.empty()) {
                outcome.output += ' ';
            }
            outcome.output += values.at(i);
        }
    }
    outcome.output += '\n';
    return outcome;
}

}  // namespace

CommandRegistry busybox_registry() {
    // Start from the full command set so the ordinary reconnaissance a bot
    // does, ls and cat and ps, still answers, then replace the handlers an
    // embedded device gives differently.
    CommandRegistry registry = CommandRegistry::standard();

    registry.add("busybox", cmd_busybox);
    registry.add("/bin/busybox", cmd_busybox);
    registry.add("tftp", cmd_tftp);
    registry.add("ftpget", cmd_ftpget);
    registry.add("uname", cmd_uname);

    registry.add("which", cmd_which);
    add_device_programs(registry);
    add_device_applets(registry);

    // The device runs the files in its $PATH. The menu words a bot sends
    // (enable, system, shell) are no file here, so ash says "not found", as
    // on the camera.
    registry.require_files();
    registry.allow_without_file("help");  // an ash builtin, not a file
    for (const auto name : kApplets) {
        registry.add_applet(std::string(name));
    }
    for (const auto name : kMoreApplets) {
        registry.add_applet(std::string(name));
    }

    // A camera's firmware has BusyBox and little else: none of Ubuntu's
    // compilers, interpreters, package tools or service manager. A bot that
    // probes for them must find them missing, as on the real device. curl
    // stays, as some firmware ships it, and it is how a download is seen.
    for (const char* missing : {"apt",          "apt-get",    "bash", "base64",
                                "dir",          "docker",     "gawk", "gcc",
                                "gcc-11",       "git",        "htop", "iptables-legacy",
                                "iptables-nft", "lscpu",      "mawk", "nc.openbsd",
                                "nproc",        "perl",       "php",  "python",
                                "python3",      "python3.10", "rev",  "scp",
                                "service",      "ss",         "ssh",  "sudo",
                                "systemctl",    "useradd",    "w",    "whereis"}) {
        registry.remove(missing);
    }
    add_applet_words(registry);
    registry.set_usage(busybox_usage);

    return registry;
}

std::string busybox_shell_banner() {
    return "\r\nBusyBox v1.19.4 (2018-11-15 13:19:42 CST) built-in shell (ash)\r\n"
           "Enter 'help' for a list of built-in commands.\r\n\r\n";
}

}  // namespace arapuca::telnet
