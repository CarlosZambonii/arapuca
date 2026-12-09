// A check shared by the SSH and the device tests: for every name a shell
// could know, `command -v`, `type`, `which` and running it must agree. A
// bot that asks `command -v wget` and then runs wget must meet one machine.
#pragma once

#include <arapuca/ssh/shell.hpp>

#include <algorithm>
#include <format>
#include <set>
#include <sstream>
#include <string>
#include <vector>

namespace arapuca::test {

/// Each name the registry answers or $PATH holds, where the four ways of
/// looking it up disagree, with what each one said. With `in_sh` every check
/// runs under `sh -c`, the dash of the Ubuntu persona.
template<class MakeShell>
std::vector<std::string> lookup_disagreements(MakeShell make_shell,
                                              const std::vector<std::string>& registered,
                                              bool in_sh = false) {
    const auto wrap = [in_sh](const std::string& line) {
        return in_sh ? "sh -c '" + line + "'" : line;
    };
    std::set<std::string> names(registered.begin(), registered.end());
    {
        ssh::Shell shell = make_shell();
        std::string path = shell.execute("echo $PATH").output;
        if (!path.empty()) {
            path.pop_back();
        }
        std::size_t start = 0;
        while (start <= path.size()) {
            const std::size_t colon = std::min(path.find(':', start), path.size());
            std::istringstream in(
                shell.execute("ls " + path.substr(start, colon - start) + " 2>/dev/null").output);
            for (std::string line; std::getline(in, line);) {
                if (!line.empty()) {
                    names.insert(line);
                }
            }
            start = colon + 1;
        }
    }
    std::vector<std::string> out;
    for (const auto& name : names) {
        if (name.find_first_of(" '\"$`\\[") != std::string::npos) {
            continue;
        }
        ssh::Shell shell = make_shell();
        const auto succeeds = [&](const std::string& line) {
            return shell.execute(wrap(line + " >/dev/null 2>&1; echo $?")).output == "0\n";
        };
        const bool command_v = succeeds("command -v " + name);
        const bool type = succeeds("type " + name);
        const bool which = succeeds("which " + name);
        const std::string kind = shell.execute(wrap("type " + name + " 2>&1")).output;
        // which finds files only: builtins and keywords it never names.
        const bool shell_word =
            kind.find("builtin") != std::string::npos || kind.find("keyword") != std::string::npos;
        // A fresh shell, in a subshell, so exit or exec end nothing else.
        ssh::Shell fresh = make_shell();
        const bool runs =
            fresh.execute(wrap("(" + name + ") </dev/null >/dev/null 2>&1; echo $?")).output !=
            "127\n";
        if (command_v != type || command_v != runs || (!shell_word && which != command_v)) {
            out.push_back(std::format("{}: command -v {}, type {}, which {}, runs {}",
                                      name,
                                      command_v,
                                      type,
                                      which,
                                      runs));
        }
    }
    return out;
}

}  // namespace arapuca::test
