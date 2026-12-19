// Shared plumbing for the text tools: where their input comes from, and the
// handlers that live in their own files.
//
// A text tool reads its operands from the fake filesystem, or standard input
// when there are none or one is "-". Like the GNU tools, a missing file is an
// error message and a failed status, and the other files are still read.
#pragma once

#include <arapuca/ssh/shell.hpp>

#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace arapuca::ssh {

struct TextSource {
    std::string name;  ///< as given, or "-" for standard input
    std::string text;  ///< owned: a staged binary's bytes are built on read
};

/// The inputs for `files`, or standard input when it is empty. Errors go to
/// `outcome` as "<tool>: <name>: No such file or directory".
[[nodiscard]] std::vector<TextSource> gather_sources(const ShellContext& context,
                                                     const std::vector<std::string>& files,
                                                     std::string_view tool,
                                                     CommandOutcome& outcome);

/// The same, for a tool that gathers its operands one call at a time (awk,
/// whose VAR=value operands sit between files): `total` carries what the
/// earlier calls already read, so the bound holds across all of them.
[[nodiscard]] std::vector<TextSource> gather_sources(const ShellContext& context,
                                                     const std::vector<std::string>& files,
                                                     std::string_view tool,
                                                     CommandOutcome& outcome,
                                                     std::size_t& total);

/// Lines without their newlines. A last line without one still counts.
[[nodiscard]] std::vector<std::string_view> split_lines(std::string_view text);

/// Join lines, each followed by a newline, stopping at a pipe's worth.
[[nodiscard]] std::string join_lines(const std::vector<std::string>& lines);

CommandOutcome cmd_sed(ShellContext& context, const std::vector<std::string>& argv);
CommandOutcome cmd_awk(ShellContext& context, const std::vector<std::string>& argv);

}  // namespace arapuca::ssh
