#include <arapuca/core/limits.hpp>
#include <arapuca/core/logging.hpp>
#include <arapuca/http/decoys.hpp>

#include <fstream>
#include <sstream>
#include <system_error>
#include <utility>

namespace arapuca::http {
namespace {

/// The file's bytes, or nothing when it is larger than a decoy can be.
std::string read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        return {};
    }
    std::string body(limits::kMaxDecoyFileBytes + 1, '\0');
    input.read(body.data(), static_cast<std::streamsize>(body.size()));
    const auto got = static_cast<std::size_t>(input.gcount());
    if (got > limits::kMaxDecoyFileBytes) {
        core::log().warn(
            "decoy {} is over {} bytes, not served", path.string(), limits::kMaxDecoyFileBytes);
        return {};
    }
    body.resize(got);
    return body;
}

/// Map a file name under the decoy directory to the request paths it answers.
/// Dots cannot start a file name in a repository checkout without being
/// awkward, so "dot-env" on disk answers "/.env" on the wire.
std::vector<std::string> request_paths_for(const std::string& filename) {
    if (filename == "dot-env") {
        return {"/.env", "/.env.local", "/.env.production", "/api/.env"};
    }
    if (filename == "git-config") {
        // Not /.git/HEAD: a HEAD file holds one ref line, and serving the
        // config there is what a scanner that checks both would notice.
        return {"/.git/config"};
    }
    if (filename == "backup.sql") {
        return {"/backup.sql", "/dump.sql", "/db.sql", "/database.sql"};
    }
    if (filename == "config.php") {
        return {"/config.php", "/wp-config.php", "/configuration.php"};
    }
    if (filename == "aws-credentials") {
        return {"/.aws/credentials", "/credentials"};
    }
    if (filename == "docker-compose.yml") {
        return {"/docker-compose.yml", "/docker-compose.yaml"};
    }
    return {"/" + filename};
}

/// The label of a decoy with no built in counterpart: its name without the
/// extension, the dot replaced the way the built in labels spell it.
std::string label_for(const std::string& filename) {
    const auto dot = filename.find('.');
    return dot == std::string::npos ? filename : filename.substr(0, dot);
}

/// The content type a web server would send for the file's extension.
std::string content_type_for(const std::string& filename) {
    const auto dot = filename.rfind('.');
    const std::string extension = dot == std::string::npos ? "" : filename.substr(dot + 1);
    if (extension == "php") {
        return "text/x-php";
    }
    if (extension == "sql") {
        return "application/sql";
    }
    if (extension == "yml" || extension == "yaml") {
        return "text/yaml";
    }
    if (extension == "json") {
        return "application/json";
    }
    if (extension == "xml") {
        return "application/xml";
    }
    if (extension == "html" || extension == "htm") {
        return "text/html";
    }
    if (extension == "ico") {
        return "image/x-icon";
    }
    return "text/plain";
}

/// A 16x16 icon, built rather than stored as a binary literal: the ICO
/// header, one directory entry, and a 32 bit bitmap of one colour with its
/// mask. A scanner that asks for /favicon.ico hashes what comes back, so
/// the shape has to be a real icon; the picture does not have to be art.
std::string favicon_body() {
    std::string body;
    const auto put16 = [&body](unsigned value) {
        body.push_back(static_cast<char>(value & 0xFFU));
        body.push_back(static_cast<char>((value >> 8U) & 0xFFU));
    };
    const auto put32 = [&body](unsigned value) {
        for (unsigned shift = 0; shift < 32; shift += 8) {
            body.push_back(static_cast<char>((value >> shift) & 0xFFU));
        }
    };
    put16(0);                              // reserved
    put16(1);                              // an icon, not a cursor
    put16(1);                              // one image
    body.push_back(16);                    // width
    body.push_back(16);                    // height
    body.push_back(0);                     // palette colours
    body.push_back(0);                     // reserved
    put16(1);                              // colour planes
    put16(32);                             // bits per pixel
    put32(40 + (16 * 16 * 4) + (16 * 4));  // image bytes: header, pixels, mask
    put32(6 + 16);                         // image offset
    put32(40);                             // BITMAPINFOHEADER size
    put32(16);                             // width
    put32(32);                             // height, pixels and mask together
    put16(1);                              // planes
    put16(32);                             // bits per pixel
    put32(0);                              // no compression
    put32(16 * 16 * 4);                    // pixel bytes
    put32(0);
    put32(0);
    put32(0);
    put32(0);
    for (int pixel = 0; pixel < 16 * 16; ++pixel) {
        body.append("\x4c\x74\x1b\xff", 4);  // BGRA, the panel's blue
    }
    body.append(std::size_t{16} * 4, '\0');  // the mask: nothing transparent
    return body;
}

}  // namespace

void DecoyStore::add(const std::string& path, Decoy decoy) {
    by_path_.insert_or_assign(path, std::move(decoy));
}

const Decoy* DecoyStore::find(std::string_view path) const {
    const auto found = by_path_.find(path);
    return found == by_path_.end() ? nullptr : &found->second;
}

std::vector<std::string> DecoyStore::paths() const {
    std::vector<std::string> out;
    out.reserve(by_path_.size());
    for (const auto& [path, decoy] : by_path_) {
        out.push_back(path);
    }
    return out;
}

DecoyStore DecoyStore::from_directory(const std::filesystem::path& directory,
                                      const std::string& hostname,
                                      const core::PersonaConfig& persona) {
    DecoyStore store = default_decoys(hostname, persona);

    std::error_code ec;
    if (directory.empty() || !std::filesystem::is_directory(directory, ec)) {
        core::log().info("no decoy directory at {}, serving the built in set", directory.string());
        return store;
    }

    std::size_t loaded = 0;
    for (const auto& entry : std::filesystem::directory_iterator(directory, ec)) {
        // symlink_status: a link in the decoy directory is not followed, so
        // it cannot make the server publish a file from elsewhere on the host.
        std::error_code status_error;
        if (!std::filesystem::is_regular_file(entry.symlink_status(status_error))) {
            continue;
        }
        if (loaded >= limits::kMaxDecoyFiles) {
            core::log().warn("more than {} decoy files in {}, the rest are ignored",
                             limits::kMaxDecoyFiles,
                             directory.string());
            break;
        }
        const std::string filename = entry.path().filename().string();
        // Documentation for whoever maintains the directory, not a page. It is
        // served as /README.md otherwise, and it says what the server is.
        if (filename.starts_with("README")) {
            continue;
        }
        const std::string body = read_file(entry.path());
        if (body.empty()) {
            core::log().warn("decoy {} is empty or unreadable, not served", filename);
            continue;
        }
        ++loaded;
        // A file that replaces a built in decoy keeps that decoy's label and
        // content type, so the events and the response headers are the same
        // whichever source the body came from.
        for (const auto& path : request_paths_for(filename)) {
            const Decoy* built_in = store.find(path);
            store.add(path,
                      built_in != nullptr
                          ? Decoy{body, built_in->content_type, built_in->label}
                          : Decoy{body, content_type_for(filename), label_for(filename)});
        }
    }

    return store;
}

DecoyStore default_decoys(const std::string& hostname, const core::PersonaConfig& persona) {
    DecoyStore store;

    const Decoy env{
        "APP_ENV=production\n"
        "APP_DEBUG=false\n"
        "APP_KEY=" +
            persona.decoy_app_key +
            "\n"
            "DB_CONNECTION=mysql\n"
            "DB_HOST=10.0.3.22\n"
            "DB_PORT=3306\n"
            "DB_DATABASE=appdb\n"
            "DB_USERNAME=appuser\n"
            "DB_PASSWORD=" +
            persona.decoy_db_password +
            "\n"
            "REDIS_HOST=10.0.3.23\n"
            "REDIS_PASSWORD=r3d1s-S3cr3t-88\n"
            "MAIL_HOST=smtp.mailtrap.io\n"
            "MAIL_USERNAME=a1b2c3d4e5f6\n"
            "MAIL_PASSWORD=smtp-Xk92LmQp\n"
            "AWS_ACCESS_KEY_ID=" +
            persona.decoy_aws_access_key_id +
            "\n"
            "AWS_SECRET_ACCESS_KEY=" +
            persona.decoy_aws_secret_access_key + "\n",
        "text/plain",
        "env"};
    for (const auto* path : {"/.env", "/.env.local", "/.env.production", "/api/.env"}) {
        store.add(path, env);
    }

    const Decoy git{
        "[core]\n"
        "\trepositoryformatversion = 0\n"
        "\tfilemode = true\n"
        "\tbare = false\n"
        "\tlogallrefupdates = true\n"
        "[remote \"origin\"]\n"
        "\turl = https://deploy:ghp_8kL2mNqR5tV9wX1yZ3aB6cD0eF4gH7@git.internal/app.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n"
        "\tremote = origin\n"
        "\tmerge = refs/heads/main\n",
        "text/plain",
        "git-config"};
    store.add("/.git/config", git);
    store.add("/.git/HEAD", Decoy{"ref: refs/heads/main\n", "text/plain", "git-config"});

    const Decoy config_php{
        "<?php\n"
        "define('DB_NAME', 'appdb');\n"
        "define('DB_USER', 'appuser');\n"
        "define('DB_PASSWORD', '" +
            persona.decoy_db_password +
            "');\n"
            "define('DB_HOST', '10.0.3.22');\n"
            "define('AUTH_KEY', 'q2ZnR8vT5xB1cE4gJ7mP0sV3yA6dG9jL');\n"
            "define('SECURE_AUTH_KEY', 'w5yB8eH1kN4qT7wZ0cF3iL6oR9uX2aD5');\n"
            "$table_prefix = 'wp_';\n"
            "define('WP_DEBUG', false);\n",
        "text/x-php",
        "config-php"};
    for (const auto* path : {"/config.php", "/wp-config.php", "/configuration.php"}) {
        store.add(path, config_php);
    }

    const Decoy backup{
        "-- MySQL dump 10.13  Distrib 8.0.35, for Linux (x86_64)\n"
        "--\n"
        "-- Host: 10.0.3.22    Database: appdb\n"
        "-- ------------------------------------------------------\n"
        "DROP TABLE IF EXISTS `users`;\n"
        "CREATE TABLE `users` (\n"
        "  `id` int NOT NULL AUTO_INCREMENT,\n"
        "  `email` varchar(255) NOT NULL,\n"
        "  `password_hash` varchar(255) NOT NULL,\n"
        "  `role` varchar(32) DEFAULT 'user',\n"
        "  PRIMARY KEY (`id`)\n"
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n"
        "INSERT INTO `users` VALUES\n"
        "(1,'admin@example.invalid',"
        "'$2y$10$N9qo8uLOickgx2ZMRZoMye1J8kFqCZ0hFJ4mQ7xR2vN5bY9cD3fG.','admin'),\n"
        "(2,'deploy@example.invalid',"
        "'$2y$10$xK7mQ2vN9bR4tY6wZ1cD3OpL8sF5gH2jK9mN4qR7tV1wX6yZ3aB5u','user');\n",
        "application/sql",
        "backup-sql"};
    for (const auto* path : {"/backup.sql", "/dump.sql", "/db.sql", "/database.sql"}) {
        store.add(path, backup);
    }

    const Decoy aws{
        "[default]\n"
        "aws_access_key_id = " +
            persona.decoy_aws_access_key_id +
            "\n"
            "aws_secret_access_key = " +
            persona.decoy_aws_secret_access_key +
            "\n"
            "region = sa-east-1\n",
        "text/plain",
        "aws-credentials"};
    store.add("/.aws/credentials", aws);
    store.add("/credentials", aws);

    const Decoy compose{
        "services:\n"
        "  web:\n"
        "    image: registry.internal/app:1.8.2\n"
        "    environment:\n"
        "      - DB_PASSWORD=" +
            persona.decoy_db_password +
            "\n"
            "    ports:\n"
            "      - \"8000:8000\"\n",
        "text/yaml",
        "docker-compose"};
    store.add("/docker-compose.yml", compose);
    store.add("/docker-compose.yaml", compose);

    store.add(
        "/server-status",
        // Only the heading. The server version, the clock, the uptime
        // and the counters are added per request by the HTTP service,
        // so they move the way a live server's do.
        Decoy{"Apache Server Status for " + hostname + "\n", "text/plain", "server-status", true});

    // The two files every browser and crawler asks for before anything
    // else. A 404 for both is what a bare Apache gives, and a site with
    // an admin panel usually has both, so the panel answers with them.
    store.add("/favicon.ico", Decoy{favicon_body(), "image/x-icon", "favicon"});
    store.add("/robots.txt",
              Decoy{"User-agent: *\n"
                    "Disallow: /admin/\n"
                    "Disallow: /login\n"
                    "Disallow: /phpmyadmin/\n",
                    "text/plain",
                    "robots"});

    return store;
}

}  // namespace arapuca::http
