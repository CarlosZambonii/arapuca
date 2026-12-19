#include <arapuca/core/logging.hpp>
#include <arapuca/core/persona_state.hpp>
#include <arapuca/util/private_file.hpp>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <fstream>
#include <ranges>
#include <sstream>
#include <system_error>

namespace arapuca::core {

namespace {

std::vector<RememberedFile> cap_remembered(std::vector<RememberedFile> files);

constexpr std::size_t kMaxStateFileBytes = std::size_t{256} * 1024;
constexpr std::size_t kMaxAuthLogLineBytes = 256;

/// A name that can be stored on one line of the state file and shown back
/// in the fake filesystem: no path separators, no whitespace, no controls.
bool plain_name(std::string_view name, std::size_t limit) {
    if (name.empty() || name.size() > limit || name == "." || name == "..") {
        return false;
    }
    return std::ranges::all_of(name, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '.' || c == '_' || c == '-' || c == '+';
    });
}

/// A remembered file's name: a plain base name (a top-level /tmp
/// mark, which may carry a space, as `touch "my mark"` leaves one),
/// or a relative path under a remembered root: tmp/sub/file,
/// home/<user>/file, root/file, dev/shm/file, var/tmp/file. No
/// absolute path, no empty, "." or ".." component, no control.
bool plain_file_name(std::string_view name) {
    if (name.empty() || name.size() > 160) {
        return false;
    }
    if (!std::ranges::all_of(name, [](char c) {
            const auto byte = static_cast<unsigned char>(c);
            return byte >= 0x20 && byte < 0x7f;
        })) {
        return false;
    }
    if (name.find('/') == std::string_view::npos) {
        return name.size() <= 64 && name != "." && name != "..";
    }
    const bool rooted = name.starts_with("tmp/") || name.starts_with("home/") ||
                        name.starts_with("root/") || name.starts_with("dev/shm/") ||
                        name.starts_with("var/tmp/");
    if (!rooted) {
        return false;
    }
    std::size_t at = 0;
    while (at <= name.size()) {
        const std::size_t slash = name.find('/', at);
        const std::string_view part =
            name.substr(at, slash == std::string_view::npos ? slash : slash - at);
        if (part.empty() || part.size() > 64 || part == "." || part == "..") {
            return false;
        }
        if (slash == std::string_view::npos) {
            break;
        }
        at = slash + 1;
    }
    return true;
}

/// A mode string `ls -l` could have printed, or empty.
bool plain_mode(std::string_view mode) {
    if (mode.empty()) {
        return true;
    }
    if (mode.size() != 10 || std::string_view("-dlbcps").find(mode[0]) == std::string_view::npos) {
        return false;
    }
    return std::ranges::all_of(mode.substr(1), [](char c) {
        return std::string_view("rwxstST-").find(c) != std::string_view::npos;
    });
}

bool plain_address(std::string_view address) {
    return !address.empty() && address.size() <= 64 && std::ranges::all_of(address, [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
               c == '.' || c == ':' || c == '-';
    });
}

/// The address a remembered login is shown from. The real peer address
/// is never persisted: the next visitor reads the MOTD and auth.log,
/// and a real address there hands one attacker the previous one's
/// address (the operator's included, when they test from home). Each
/// visit is staged from a workstation address on the persona's LAN,
/// varying deterministically with the visit's epoch: the same visit
/// always stages the same pair, so the MOTD and the auth.log line of
/// one login agree, and the next visit moves, as a DHCP lease does.
std::uint32_t staged_hash(std::string_view user, std::int64_t epoch) {
    std::uint32_t hash = 2166136261U;
    for (const char c : user) {
        hash = (hash ^ static_cast<unsigned char>(c)) * 16777619U;
    }
    auto mix = static_cast<std::uint64_t>(epoch);
    for (int i = 0; i < 8; ++i) {
        hash = (hash ^ static_cast<unsigned char>(mix & 0xffU)) * 16777619U;
        mix >>= 8U;
    }
    return hash;
}

std::string staged_login_address(std::string_view user, std::int64_t epoch) {
    // 10.0.3.9 to 10.0.3.48, skipping the host itself (.14) and the
    // neighbours /etc/hosts names (.22 staging, .23 redis).
    int host = 9 + static_cast<int>(staged_hash(user, epoch) % 40U);
    if (host >= 14) {
        ++host;
    }
    if (host >= 22) {
        host += 2;
    }
    return "10.0.3." + std::to_string(host);
}

std::uint16_t staged_login_port(std::string_view user, std::int64_t epoch) {
    return static_cast<std::uint16_t>(40000U + (staged_hash(user, epoch) >> 8U) % 20000U);
}

/// Whether an address is one the staging could have produced, so an
/// auth.log line already staged keeps its pair and only a line naming
/// somewhere else (a real peer, from a state file written before the
/// staging) is rewritten.
bool staged_address(std::string_view address) {
    constexpr std::string_view kPrefix = "10.0.3.";
    if (!address.starts_with(kPrefix)) {
        return false;
    }
    const std::string_view rest = address.substr(kPrefix.size());
    int host = 0;
    const auto [end, error] = std::from_chars(rest.data(), rest.data() + rest.size(), host);
    return error == std::errc{} && end == rest.data() + rest.size() && host >= 9 && host <= 51 &&
           host != 14 && host != 22 && host != 23;
}

/// Rewrite the peer in an auth log line to the staged address of the
/// user it names, on the way in and on load, so a state file written
/// before this rule cannot keep showing a real address either.
std::string scrub_auth_line(std::string line, std::int64_t epoch = 0) {
    const std::size_t from = line.find(" from ");
    if (from == std::string::npos) {
        return line;
    }
    const std::size_t address_at = from + 6;
    const std::size_t port_at = line.find(" port ", address_at);
    if (port_at == std::string::npos) {
        return line;
    }
    std::string user = "deploy";
    const std::size_t for_at = line.rfind(" for ", from);
    if (for_at != std::string::npos) {
        user = line.substr(for_at + 5, from - (for_at + 5));
    }
    if (staged_address(line.substr(address_at, port_at - address_at))) {
        return line;  // already staged: the MOTD names this same pair
    }
    const std::size_t digits_at = port_at + 6;
    std::size_t digits_end = digits_at;
    while (digits_end < line.size() &&
           std::isdigit(static_cast<unsigned char>(line[digits_end])) != 0) {
        ++digits_end;
    }
    // A line with no visit epoch to stage from (a state file from
    // before the staging) takes the epoch-free pair.
    return line.substr(0, address_at) + staged_login_address(user, epoch) + " port " +
           std::to_string(staged_login_port(user, epoch)) + line.substr(digits_end);
}

/// One printable line, capped: an auth log line is shown to the next
/// attacker, so nothing in it may break out of its line or carry terminal
/// escapes.
std::string one_line(std::string_view text, std::size_t limit) {
    std::string out;
    for (const char c : text) {
        if (out.size() >= limit) {
            break;
        }
        const auto byte = static_cast<unsigned char>(c);
        out += (byte >= 0x20 && byte < 0x7f) ? c : ' ';
    }
    while (!out.empty() && out.back() == ' ') {
        out.pop_back();
    }
    return out;
}

constexpr std::string_view kBase64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(std::string_view data) {
    std::string out;
    for (std::size_t i = 0; i < data.size(); i += 3) {
        const std::size_t rest = std::min<std::size_t>(3, data.size() - i);
        std::uint32_t value = 0;
        for (std::size_t j = 0; j < 3; ++j) {
            value = (value << 8U) |
                    (j < rest ? static_cast<unsigned char>(data[i + j]) : std::uint32_t{0});
        }
        out += kBase64[(value >> 18U) & 63U];
        out += kBase64[(value >> 12U) & 63U];
        out += rest > 1 ? kBase64[(value >> 6U) & 63U] : '=';
        out += rest > 2 ? kBase64[value & 63U] : '=';
    }
    return out;
}

/// Decode at most `limit` bytes; nothing when the text is not base64 or
/// decodes past the limit, so a tampered state file cannot smuggle a
/// larger remembered file than the caps allow.
std::optional<std::string> base64_decode(std::string_view text, std::size_t limit) {
    std::string out;
    std::uint32_t value = 0;
    int bits = 0;
    for (const char c : text) {
        if (c == '=') {
            break;
        }
        const std::size_t digit = kBase64.find(c);
        if (digit == std::string_view::npos) {
            return std::nullopt;
        }
        value = (value << 6U) | static_cast<std::uint32_t>(digit);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out += static_cast<char>((value >> static_cast<unsigned>(bits)) & 0xffU);
            if (out.size() > limit) {
                return std::nullopt;
            }
        }
    }
    return out;
}

std::int64_t parse_i64(std::string_view text, std::int64_t fallback = 0) {
    std::int64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    return error == std::errc{} && end == text.data() + text.size() ? value : fallback;
}

std::uint64_t parse_u64(std::string_view text) {
    std::uint64_t value = 0;
    const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
    return error == std::errc{} && end == text.data() + text.size() ? value : 0;
}

}  // namespace

std::int64_t now_epoch_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

PersonaState::PersonaState(std::filesystem::path path) : path_(std::move(path)) {
    if (!path_.empty()) {
        load();
        persistent_ = true;
    }
}

void PersonaState::load() {
    std::ifstream in(path_, std::ios::binary);
    if (!in) {
        return;  // first run, or unreadable: start fresh, save will tell
    }
    std::string text(kMaxStateFileBytes, '\0');
    in.read(text.data(), static_cast<std::streamsize>(text.size()));
    text.resize(static_cast<std::size_t>(in.gcount()));
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        load_line(line);
    }
    // The caps hold on the way in too, whatever wrote the file.
    remembered_ = cap_remembered(remembered_);
    if (auth_log_.size() > kMaxAuthLogLines) {
        auth_log_.erase(
            auth_log_.begin(),
            auth_log_.begin() + static_cast<std::ptrdiff_t>(auth_log_.size() - kMaxAuthLogLines));
    }
    while (last_logins_.size() > kMaxLastLogins) {
        last_logins_.erase(last_logins_.begin());
    }
}

void PersonaState::load_line(const std::string& line) {
    std::istringstream fields(line);
    std::string kind;
    if (!(fields >> kind)) {
        return;
    }
    if (kind == "persona") {
        load_persona_line(fields);
    } else if (kind == "tmpfile3") {
        load_tmpfile3_line(fields);
    } else if (kind == "tmpfile2") {
        load_tmpfile2_line(fields);
    } else if (kind == "tmpfile") {
        load_tmpfile_line(fields);
    } else if (kind == "authlog") {
        load_authlog_line(fields);
    } else if (kind == "login") {
        load_login_line(fields);
    }
}

void PersonaState::load_persona_line(std::istream& fields) {
    std::string name;
    std::string boot;
    std::string accesses;
    std::string last_uptime;
    std::string next_pid;
    if (fields >> name >> boot >> accesses >> last_uptime && plain_name(name, 32)) {
        Persona persona;
        persona.boot_epoch = parse_i64(boot);
        persona.accesses = parse_u64(accesses);
        persona.last_uptime = std::max<std::int64_t>(0, parse_i64(last_uptime));
        if (fields >> next_pid) {
            const auto claimed = parse_i64(next_pid);
            persona.next_session_pid =
                claimed >= 30000 && claimed <= 4194303 ? static_cast<int>(claimed) : 0;
        }
        personas_[name] = persona;
    }
}

void PersonaState::load_tmpfile3_line(std::istream& fields) {
    // tmpfile3 persona name64 mtime owner group mode64 inode declared order content64
    std::string persona;
    std::string name64;
    std::string mtime;
    std::string owner;
    std::string group;
    std::string mode64;
    std::string inode;
    std::string declared;
    std::string order;
    std::string encoded;
    if (fields >> persona >> name64 >> mtime >> owner >> group >> mode64 >> inode >> declared >>
            order >> encoded &&
        (persona == "ssh" || persona == "telnet") && plain_name(owner, 32) &&
        plain_name(group, 32)) {
        const auto name = base64_decode(name64, 160);
        const auto mode =
            mode64 == "-" ? std::optional<std::string>("") : base64_decode(mode64, 16);
        auto content = encoded == "-" ? std::optional<std::string>("")
                                      : base64_decode(encoded, kMaxRememberedFileBytes);
        if (name && plain_file_name(*name) && mode && plain_mode(*mode) && content) {
            RememberedFile file{
                *name, std::move(*content), owner, parse_i64(mtime), persona, {}, 0, 0, 0, {}};
            file.group = group;
            file.mode = *mode;
            file.inode = parse_u64(inode);
            file.declared_size = parse_u64(declared);
            file.order = parse_u64(order);
            remembered_.push_back(std::move(file));
        }
    }
}

void PersonaState::load_tmpfile2_line(std::istream& fields) {
    // tmpfile2 persona name64 mtime owner mode64 inode declared order content64
    std::string persona;
    std::string name64;
    std::string mtime;
    std::string owner;
    std::string mode64;
    std::string inode;
    std::string declared;
    std::string order;
    std::string encoded;
    if (fields >> persona >> name64 >> mtime >> owner >> mode64 >> inode >> declared >> order >>
            encoded &&
        (persona == "ssh" || persona == "telnet") && plain_name(owner, 32)) {
        const auto name = base64_decode(name64, 160);
        const auto mode =
            mode64 == "-" ? std::optional<std::string>("") : base64_decode(mode64, 16);
        auto content = encoded == "-" ? std::optional<std::string>("")
                                      : base64_decode(encoded, kMaxRememberedFileBytes);
        if (name && plain_file_name(*name) && mode && plain_mode(*mode) && content) {
            RememberedFile file{
                *name, std::move(*content), owner, parse_i64(mtime), persona, {}, 0, 0, 0, {}};
            file.group = owner;
            file.mode = *mode;
            file.inode = parse_u64(inode);
            file.declared_size = parse_u64(declared);
            file.order = parse_u64(order);
            remembered_.push_back(std::move(file));
        }
    }
}

void PersonaState::load_tmpfile_line(std::istream& fields) {
    std::string persona;
    std::string name;
    std::string mtime;
    std::string owner;
    std::string encoded;
    if (fields >> persona >> name >> mtime >> owner >> encoded &&
        (persona == "ssh" || persona == "telnet") && plain_name(name, 64) &&
        plain_name(owner, 32)) {
        if (auto content = base64_decode(encoded, kMaxRememberedFileBytes)) {
            remembered_.push_back(
                {name, std::move(*content), owner, parse_i64(mtime), persona, {}, 0, 0, 0, {}});
        }
    }
}

void PersonaState::load_authlog_line(std::istream& fields) {
    std::string encoded;
    if (fields >> encoded) {
        if (auto decoded = base64_decode(encoded, kMaxAuthLogLineBytes)) {
            const std::string clean = one_line(*decoded, kMaxAuthLogLineBytes);
            if (!clean.empty()) {
                std::int64_t epoch = 0;
                const std::size_t from = clean.find(" from ");
                const std::size_t for_at =
                    from == std::string::npos ? std::string::npos : clean.rfind(" for ", from);
                if (for_at != std::string::npos) {
                    const std::string user = clean.substr(for_at + 5, from - (for_at + 5));
                    if (const auto login = last_logins_.find(user); login != last_logins_.end()) {
                        epoch = login->second.epoch;
                    }
                }
                auth_log_.push_back(scrub_auth_line(clean, epoch));
            }
        }
    }
}

void PersonaState::load_login_line(std::istream& fields) {
    std::string user;
    std::string epoch;
    std::string address;
    std::string port;
    if (fields >> user >> epoch >> address >> port && plain_name(user, 32) &&
        plain_address(address)) {
        (void)address;
        (void)port;
        const std::int64_t when = parse_i64(epoch);
        // The stored address is staged already; recomputing from
        // the epoch keeps a state file written before the staging
        // from showing a real peer, and names the same pair.
        last_logins_[user] = {
            when, staged_login_address(user, when), staged_login_port(user, when)};
    }
}

void PersonaState::save_locked() {
    if (path_.empty()) {
        return;
    }
    std::ostringstream out;
    out << "# arapuca persona state v1\n";
    for (const auto& [name, persona] : personas_) {
        out << "persona " << name << ' ' << persona.boot_epoch << ' ' << persona.accesses << ' '
            << persona.last_uptime << ' ' << persona.next_session_pid << '\n';
    }
    for (const auto& [user, login] : last_logins_) {
        out << "login " << user << ' ' << login.epoch << ' ' << login.address << ' ' << login.port
            << '\n';
    }
    for (const std::string& line : auth_log_) {
        out << "authlog " << base64_encode(line) << '\n';
    }
    for (const RememberedFile& file : remembered_) {
        out << "tmpfile3 " << file.persona << ' ' << base64_encode(file.name) << ' '
            << file.mtime_epoch << ' ' << file.owner << ' '
            << (file.group.empty() ? file.owner : file.group) << ' '
            << (file.mode.empty() ? "-" : base64_encode(file.mode)) << ' ' << file.inode << ' '
            << file.declared_size << ' ' << file.order << ' '
            << (file.content.empty() ? "-" : base64_encode(file.content)) << '\n';
    }
    const std::string text = out.str();

    std::error_code ec;
    const std::filesystem::path dir = path_.parent_path();
    if (!dir.empty()) {
        std::filesystem::create_directories(dir, ec);
    }
    // Staged beside the target under a unique name, private from the
    // first byte, and renamed over it: the file holds attacker-chosen
    // content and login addresses, and a fixed temporary name could be
    // pre-planted readable or as a link.
    const bool ok = util::write_private_file_atomically(path_, text);
    if (!ok) {
        persistent_ = false;
        if (!save_failed_) {
            save_failed_ = true;
            log().warn("cannot write persona state to {}; persona clocks will reset on restart",
                       path_.string());
        }
        return;
    }
    persistent_ = true;
}

PersonaState::Persona& PersonaState::persona_locked(const std::string& name,
                                                    double initial_uptime,
                                                    std::int64_t now) {
    Persona& persona = personas_[name];
    if (persona.boot_epoch == 0) {
        persona.boot_epoch = now - static_cast<std::int64_t>(initial_uptime);
        save_locked();
    } else if (persona.boot_epoch > now - persona.last_uptime) {
        // The wall clock moved back past the recorded uptime. Keep the
        // uptime: the fake machine did not reboot just because the real
        // clock was set.
        persona.boot_epoch = now - persona.last_uptime;
        save_locked();
    }
    return persona;
}

std::int64_t PersonaState::boot_epoch(const std::string& persona,
                                      double initial_uptime,
                                      std::int64_t now_epoch) {
    const std::lock_guard lock(mutex_);
    return persona_locked(persona, initial_uptime, now_epoch).boot_epoch;
}

void PersonaState::note_uptime(const std::string& persona,
                               double uptime_seconds,
                               std::int64_t now_epoch) {
    const std::lock_guard lock(mutex_);
    Persona& entry = personas_[persona];
    const auto uptime = static_cast<std::int64_t>(uptime_seconds);
    if (uptime > entry.last_uptime) {
        entry.last_uptime = uptime;
        if (now_epoch - entry.last_noted_epoch >= 60) {
            entry.last_noted_epoch = now_epoch;
            save_locked();
        }
    }
}

std::uint64_t PersonaState::accesses(const std::string& persona) {
    const std::lock_guard lock(mutex_);
    return personas_[persona].accesses;
}

void PersonaState::record_accesses(const std::string& persona, std::uint64_t total) {
    const std::lock_guard lock(mutex_);
    Persona& entry = personas_[persona];
    if (total > entry.accesses) {
        entry.accesses = total;
        save_locked();
    }
}

std::vector<RememberedFile> PersonaState::remembered_files(const std::string& persona) {
    const std::lock_guard lock(mutex_);
    std::vector<RememberedFile> out;
    for (const RememberedFile& file : remembered_) {
        if (file.persona == persona) {
            out.push_back(file);
        }
    }
    return out;
}

namespace {

std::vector<RememberedFile> cap_remembered(std::vector<RememberedFile> files) {
    // Clean and truncate first: a file past the per-file cap keeps its
    // declared size and the head of its content, so it comes back the
    // size it was, not vanished.
    std::vector<RememberedFile> clean;
    for (RememberedFile& file : files) {
        if (!plain_file_name(file.name)) {
            continue;
        }
        if (!plain_name(file.owner, 32)) {
            file.owner = "root";
        }
        if (!plain_mode(file.mode)) {
            file.mode.clear();
        }
        if (file.persona != "ssh" && file.persona != "telnet") {
            file.persona = "ssh";
        }
        if (file.declared_size < file.content.size()) {
            file.declared_size = file.content.size();
        }
        if (file.content.size() > PersonaState::kMaxRememberedFileBytes) {
            file.content.resize(PersonaState::kMaxRememberedFileBytes);
        }
        clean.push_back(std::move(file));
    }
    // One entry per (persona, name): the newest of duplicates wins.
    std::ranges::stable_sort(clean, [](const RememberedFile& a, const RememberedFile& b) {
        return a.mtime_epoch != b.mtime_epoch ? a.mtime_epoch < b.mtime_epoch : a.order < b.order;
    });
    std::vector<RememberedFile> unique;
    for (RememberedFile& file : clean) {
        std::erase_if(unique, [&](const RememberedFile& other) {
            return other.name == file.name && other.persona == file.persona;
        });
        unique.push_back(std::move(file));
    }
    // The caps are per persona: a flood on the SSH host must not expel
    // the camera's marks. Newest first while they apply, so the oldest
    // marks go, by mtime and then by the order they were left in.
    std::vector<RememberedFile> kept;
    for (const char* persona : {"ssh", "telnet"}) {
        std::size_t count = 0;
        std::size_t total = 0;
        std::vector<RememberedFile> mine;
        for (const RememberedFile& file : std::views::reverse(unique)) {
            if (file.persona != persona) {
                continue;
            }
            if (count >= PersonaState::kMaxRememberedFiles ||
                total + file.content.size() > PersonaState::kMaxRememberedTotalBytes) {
                continue;
            }
            ++count;
            total += file.content.size();
            mine.push_back(file);
        }
        std::ranges::reverse(mine);
        kept.insert(
            kept.end(), std::make_move_iterator(mine.begin()), std::make_move_iterator(mine.end()));
    }
    // Oldest first overall, the order remembered_files promises.
    std::ranges::stable_sort(kept, [](const RememberedFile& a, const RememberedFile& b) {
        return a.mtime_epoch != b.mtime_epoch ? a.mtime_epoch < b.mtime_epoch : a.order < b.order;
    });
    return kept;
}

}  // namespace

std::vector<RememberedFile> PersonaState::remember_files(std::vector<RememberedFile> files) {
    std::vector<RememberedFile> kept = cap_remembered(std::move(files));
    const std::lock_guard lock(mutex_);
    remembered_ = kept;
    save_locked();
    return kept;
}

std::vector<RememberedFile> PersonaState::update_remembered(std::vector<RememberedFile> upserts,
                                                            const std::set<std::string>& removals,
                                                            const std::string& persona) {
    const std::lock_guard lock(mutex_);
    for (RememberedFile& up : upserts) {
        up.persona = persona;
    }
    std::vector<RememberedFile> merged;
    for (const RememberedFile& file : remembered_) {
        const bool mine = file.persona == persona;
        const bool replaced = mine && std::ranges::any_of(upserts, [&](const RememberedFile& up) {
                                  return up.name == file.name;
                              });
        if (!replaced && !(mine && removals.contains(file.name))) {
            merged.push_back(file);
        }
    }
    merged.insert(merged.end(),
                  std::make_move_iterator(upserts.begin()),
                  std::make_move_iterator(upserts.end()));
    std::vector<RememberedFile> kept = cap_remembered(std::move(merged));
    const auto same = [](const RememberedFile& a, const RememberedFile& b) {
        return a.name == b.name && a.content == b.content && a.owner == b.owner &&
               a.group == b.group && a.mtime_epoch == b.mtime_epoch && a.persona == b.persona &&
               a.mode == b.mode && a.inode == b.inode && a.declared_size == b.declared_size &&
               a.order == b.order;
    };
    if (!std::ranges::equal(kept, remembered_, same)) {
        remembered_ = kept;
        save_locked();
    }
    std::vector<RememberedFile> mine;
    for (const RememberedFile& file : kept) {
        if (file.persona == persona) {
            mine.push_back(file);
        }
    }
    return mine;
}

std::vector<std::string> PersonaState::auth_log_lines() {
    const std::lock_guard lock(mutex_);
    return auth_log_;
}

void PersonaState::append_auth_log(const std::vector<std::string>& lines) {
    const std::lock_guard lock(mutex_);
    for (const std::string& line : lines) {
        const std::string clean = one_line(line, kMaxAuthLogLineBytes);
        if (!clean.empty()) {
            std::int64_t epoch = 0;
            const std::size_t from = clean.find(" from ");
            const std::size_t for_at =
                from == std::string::npos ? std::string::npos : clean.rfind(" for ", from);
            if (for_at != std::string::npos) {
                const std::string user = clean.substr(for_at + 5, from - (for_at + 5));
                if (const auto login = last_logins_.find(user); login != last_logins_.end()) {
                    epoch = login->second.epoch;
                }
            }
            auth_log_.push_back(scrub_auth_line(clean, epoch));
        }
    }
    if (auth_log_.size() > kMaxAuthLogLines) {
        auth_log_.erase(
            auth_log_.begin(),
            auth_log_.begin() + static_cast<std::ptrdiff_t>(auth_log_.size() - kMaxAuthLogLines));
    }
    save_locked();
}

std::optional<LastLogin> PersonaState::last_login(const std::string& user) {
    const std::lock_guard lock(mutex_);
    const auto found = last_logins_.find(user);
    return found == last_logins_.end() ? std::nullopt : std::optional(found->second);
}

void PersonaState::record_login(const std::string& user, LastLogin login) {
    if (!plain_name(user, 32)) {
        return;
    }
    // The peer address and port are replaced, never stored: see
    // staged_login_address.
    login.address = staged_login_address(user, login.epoch);
    login.port = staged_login_port(user, login.epoch);
    const std::lock_guard lock(mutex_);
    last_logins_[user] = std::move(login);
    while (last_logins_.size() > kMaxLastLogins) {
        // Drop the oldest login, not an arbitrary one.
        const auto oldest = std::ranges::min_element(
            last_logins_, {}, [](const auto& entry) { return entry.second.epoch; });
        last_logins_.erase(oldest);
    }
    save_locked();
}

int PersonaState::claim_session_pid(const std::string& persona, int step) {
    const std::lock_guard lock(mutex_);
    Persona& entry = personas_[persona];
    if (entry.next_session_pid == 0) {
        // A fresh persona starts where its shipped log left off, in
        // the five digit range ps gives a pid.
        entry.next_session_pid = 41122;
    }
    const int claimed = entry.next_session_pid;
    int next = claimed + std::clamp(step, 1, 1000);
    if (next > 4194303) {
        next = 30000 + (next - 4194304);
    }
    entry.next_session_pid = next;
    save_locked();
    return claimed;
}

PersonaClock::PersonaClock(std::shared_ptr<PersonaState> state,
                           std::string persona,
                           double initial_uptime)
    : state_(std::move(state)), persona_(std::move(persona)) {
    const std::int64_t now = now_epoch_seconds();
    boot_epoch_ = state_ == nullptr ? now - static_cast<std::int64_t>(initial_uptime)
                                    : state_->boot_epoch(persona_, initial_uptime, now);
    base_uptime_ = std::max(initial_uptime, static_cast<double>(now - boot_epoch_));
}

PersonaClock::PersonaClock(std::shared_ptr<PersonaState> state,
                           std::string persona,
                           double initial_uptime,
                           std::int64_t boot_epoch)
    : state_(std::move(state)),
      persona_(std::move(persona)),
      boot_epoch_(boot_epoch),
      base_uptime_(initial_uptime) {}

std::shared_ptr<PersonaClock> PersonaClock::fixed(std::string persona,
                                                  double initial_uptime,
                                                  std::int64_t now_epoch) {
    return std::shared_ptr<PersonaClock>(
        new PersonaClock(nullptr,
                         std::move(persona),
                         initial_uptime,
                         now_epoch - static_cast<std::int64_t>(initial_uptime)));
}

double PersonaClock::uptime_seconds(std::int64_t now_epoch,
                                    std::chrono::steady_clock::time_point steady_now) const {
    const auto wall = static_cast<double>(now_epoch - boot_epoch_);
    const double monotonic =
        base_uptime_ + std::chrono::duration<double>(steady_now - steady_start_).count();
    // Whichever clock has advanced further: the wall clock keeps the
    // persona honest across restarts, the monotonic clock keeps it moving
    // inside a line and through a wall clock step backwards.
    return std::max({wall, monotonic, 0.0});
}

double PersonaClock::uptime_seconds() const {
    return uptime_seconds(now_epoch_seconds(), std::chrono::steady_clock::now());
}

void PersonaClock::note_uptime() const {
    if (state_ != nullptr) {
        state_->note_uptime(persona_, uptime_seconds(), now_epoch_seconds());
    }
}

std::array<double, 3> persona_load(const std::string& persona, double uptime_seconds) {
    // Slow deterministic drift: sums of sines with unrelated periods, so
    // the triple wanders without repeating on any short cycle and two
    // sessions at the same uptime read the same load.
    const double t = uptime_seconds;
    if (persona == "telnet") {
        return {
            std::max(0.05, 1.02 + 0.11 * std::sin(t / 613.0) + 0.05 * std::sin(t / 173.0 + 1.7)),
            std::max(0.05, 1.04 + 0.07 * std::sin(t / 1499.0 + 0.6)),
            std::max(0.05, 1.05 + 0.05 * std::sin(t / 3607.0 + 2.9))};
    }
    return {std::max(0.01, 0.08 + 0.045 * std::sin(t / 541.0 + 0.4) + 0.02 * std::sin(t / 149.0)),
            std::max(0.01, 0.12 + 0.035 * std::sin(t / 1327.0 + 2.1)),
            std::max(0.01, 0.09 + 0.025 * std::sin(t / 3313.0 + 4.0))};
}

}  // namespace arapuca::core
