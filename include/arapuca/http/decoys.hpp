// The files an attacker is meant to find.
//
// A scanner that requests /.env and gets a 404 learns nothing and moves on. A
// scanner that gets a plausible .env with credentials in it takes them away,
// and whatever it does with them next is visible from somewhere else. The
// decoy hit is therefore one of the highest signal events this honeypot
// produces.
//
// Every credential in these files is fabricated and invalid. They are shaped
// to look real, including key lengths and prefixes, and none of them opens
// anything.
#pragma once

#include <arapuca/core/config.hpp>

#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace arapuca::http {

struct Decoy {
    std::string body;
    std::string content_type = "text/plain";
    /// Short name for the event, for example "env" or "git-config".
    std::string label;
    /// The built in server-status page, whose counters the HTTP service
    /// fills in per request. A file in the decoy directory that replaces
    /// it is served as written, so only the built in one carries this.
    bool dynamic_status = false;
};

class DecoyStore {
public:
    /// Load every file in `directory`. A missing directory is not an error:
    /// the honeypot still serves its admin panel and its catch all.
    /// `hostname` names the host the built in server-status decoy reports;
    /// the default is the host this sensor impersonates out of the box.
    /// `persona` carries the fabricated secrets the built in decoys are
    /// filled with; the default is the showcase sensor's set.
    [[nodiscard]] static DecoyStore from_directory(
        const std::filesystem::path& directory,
        const std::string& hostname = "srv-web-03",
        const core::PersonaConfig& persona = core::PersonaConfig{});

    /// Register a decoy under one or more request paths.
    void add(const std::string& path, Decoy decoy);

    [[nodiscard]] const Decoy* find(std::string_view path) const;

    [[nodiscard]] std::size_t size() const {
        return by_path_.size();
    }

    [[nodiscard]] std::vector<std::string> paths() const;

private:
    std::map<std::string, Decoy, std::less<>> by_path_;
};

/// The decoys the honeypot serves when no directory is configured. Built in
/// rather than required on disk, so a bare checkout is still a working trap.
/// `hostname` is the host the server-status decoy reports; the default is
/// the host this sensor impersonates out of the box. `persona` fills the
/// fabricated secrets, so a collection sensor leaks its own invented
/// credentials rather than the showcase sensor's published ones.
[[nodiscard]] DecoyStore default_decoys(const std::string& hostname = "srv-web-03",
                                        const core::PersonaConfig& persona = core::PersonaConfig{});

}  // namespace arapuca::http
