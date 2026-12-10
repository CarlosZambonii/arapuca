#include <arapuca/core/limits.hpp>
#include <arapuca/http/decoys.hpp>
#include <arapuca/http/request_record.hpp>

#include <gtest/gtest.h>
#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace {

using arapuca::http::DecoyStore;
using arapuca::http::default_decoys;
using arapuca::http::is_sensitive_header;
using arapuca::http::RawRequest;
using arapuca::http::summarize;

RawRequest basic() {
    RawRequest request;
    request.method = "GET";
    request.path = "/.env";
    request.remote_address = "203.0.113.45";
    request.remote_port = 54122;
    request.headers = {{"Host", "srv-web-03"}, {"User-Agent", "curl/7.81.0"}, {"Accept", "*/*"}};
    return request;
}

TEST(HttpRecord, CapturesTheBasics) {
    const auto summary = summarize(basic(), 8192);
    EXPECT_EQ("GET", summary.detail.at("method").get<std::string>());
    EXPECT_EQ("/.env", summary.detail.at("path").get<std::string>());
    EXPECT_EQ("curl/7.81.0", summary.detail.at("user_agent").get<std::string>());
    EXPECT_EQ("srv-web-03", summary.detail.at("headers").at("Host").get<std::string>());
}

TEST(HttpRecord, BodyIsRecordedAndMeasured) {
    RawRequest request = basic();
    request.method = "POST";
    request.body = "username=admin&password=hunter2";

    const auto summary = summarize(request, 8192);
    EXPECT_EQ(request.body.size(), summary.detail.at("body_bytes").get<std::size_t>());
    EXPECT_EQ("username=admin&password=[redacted]", summary.detail.at("body"));
    EXPECT_FALSE(summary.detail.at("body_truncated").get<bool>());
}

// An analyst reading a payload needs to know whether they are reading all of
// it, which is why the flag exists and why the full size is kept separately.
TEST(HttpRecord, OversizedBodyIsCutAndFlagged) {
    RawRequest request = basic();
    request.body = std::string(100000, 'A');

    const auto summary = summarize(request, 1024);
    EXPECT_LE(summary.detail.at("body").get<std::string>().size(), 1024U);
    EXPECT_TRUE(summary.detail.at("body_truncated").get<bool>());
    EXPECT_EQ(100000U, summary.detail.at("body_bytes").get<std::size_t>());
}

TEST(HttpRecord, AbsentBodyProducesNoBodyField) {
    const auto summary = summarize(basic(), 8192);
    EXPECT_FALSE(summary.detail.contains("body"));
    EXPECT_EQ(0U, summary.detail.at("body_bytes").get<std::size_t>());
}

// A bearer token replayed by a scanner belongs to a third party. That it was
// sent is signal, its contents are not ours to keep.
TEST(HttpRecord, SensitiveHeadersAreRedactedNotDropped) {
    RawRequest request = basic();
    request.headers.emplace_back("Authorization", "Bearer ey.very.secret");
    request.headers.emplace_back("Cookie", "session=abc123");

    const auto summary = summarize(request, 8192);
    EXPECT_EQ("[redacted]", summary.detail.at("headers").at("Authorization").get<std::string>());
    EXPECT_EQ("[redacted]", summary.detail.at("headers").at("Cookie").get<std::string>());
}

TEST(HttpRecord, SensitiveHeaderMatchIsCaseInsensitive) {
    EXPECT_TRUE(is_sensitive_header("authorization"));
    EXPECT_TRUE(is_sensitive_header("AUTHORIZATION"));
    EXPECT_TRUE(is_sensitive_header("Cookie"));
    EXPECT_FALSE(is_sensitive_header("User-Agent"));
}

TEST(HttpRecord, HeaderCountIsBounded) {
    RawRequest request = basic();
    for (std::size_t i = 0; i < arapuca::limits::kMaxHttpHeaders * 3; ++i) {
        request.headers.emplace_back("X-Pad-" + std::to_string(i), "v");
    }

    const auto summary = summarize(request, 8192);
    EXPECT_LE(summary.detail.at("headers").size(), arapuca::limits::kMaxHttpHeaders);
    EXPECT_GT(summary.headers_dropped, 0U);
    EXPECT_TRUE(summary.detail.contains("headers_dropped"));
}

TEST(HttpRecord, LongPathIsCut) {
    RawRequest request = basic();
    request.path = "/" + std::string(arapuca::limits::kMaxHttpUrl * 3, 'a');
    const auto summary = summarize(request, 8192);
    EXPECT_LE(summary.detail.at("path").get<std::string>().size(), arapuca::limits::kMaxHttpUrl);
}

// Scanner traffic is full of malformed bytes, and a serializer throwing on
// one would be a remote denial of service.
TEST(HttpRecord, BinaryEverythingIsSerializable) {
    RawRequest request;
    request.method = std::string("\xFF\xFE", 2);
    request.path = std::string("/\x00\x01\xFF", 4);
    request.body = std::string("\xC0\xAF\xED\xA0\x80", 5);
    request.headers = {{std::string("\xFF", 1), std::string("\xFE", 1)}};

    const auto summary = summarize(request, 8192);
    EXPECT_NO_THROW({ (void)summary.detail.dump(); });
}

TEST(HttpRecord, PathTraversalIsRecordedLiterally) {
    RawRequest request = basic();
    request.path = "/../../../../etc/passwd";
    const auto summary = summarize(request, 8192);
    // Recorded exactly as sent. Nothing resolves it, because nothing here
    // touches a real filesystem.
    EXPECT_EQ("/../../../../etc/passwd", summary.detail.at("path").get<std::string>());
}

// --- decoys ---------------------------------------------------------------

TEST(Decoys, TheBuiltInSetCoversWhatScannersAskFor) {
    const auto store = default_decoys();
    for (const auto* path : {"/.env",
                             "/.git/config",
                             "/config.php",
                             "/wp-config.php",
                             "/backup.sql",
                             "/.aws/credentials",
                             "/docker-compose.yml"}) {
        EXPECT_NE(nullptr, store.find(path)) << path;
    }
}

TEST(Decoys, ContentLooksLikeTheRealThing) {
    const auto store = default_decoys();

    const auto* env = store.find("/.env");
    ASSERT_NE(nullptr, env);
    EXPECT_NE(std::string::npos, env->body.find("DB_PASSWORD"));
    EXPECT_NE(std::string::npos, env->body.find("AWS_SECRET_ACCESS_KEY"));
    EXPECT_EQ("env", env->label);

    const auto* git = store.find("/.git/config");
    ASSERT_NE(nullptr, git);
    EXPECT_NE(std::string::npos, git->body.find("[remote \"origin\"]"));
}

TEST(Decoys, UnknownPathHasNoDecoy) {
    EXPECT_EQ(nullptr, default_decoys().find("/nothing-here"));
}

// The server-status decoy names the host the sensor impersonates: a sensor
// configured as another host reports that name, not the shipped one.
TEST(Decoys, ServerStatusNamesTheConfiguredHost) {
    const auto renamed = default_decoys("srv-au-01");
    const auto* status = renamed.find("/server-status");
    ASSERT_NE(nullptr, status);
    EXPECT_EQ("Apache Server Status for srv-au-01\n", status->body);
    const auto shipped = default_decoys();
    const auto* original = shipped.find("/server-status");
    ASSERT_NE(nullptr, original);
    EXPECT_EQ("Apache Server Status for srv-web-03\n", original->body);
}

TEST(Decoys, SeveralPathsShareOneDecoy) {
    const auto store = default_decoys();
    const auto* a = store.find("/.env");
    const auto* b = store.find("/.env.production");
    ASSERT_NE(nullptr, a);
    ASSERT_NE(nullptr, b);
    EXPECT_EQ(a->body, b->body);
}

TEST(Decoys, MissingDirectoryFallsBackToTheBuiltInSet) {
    const auto store = DecoyStore::from_directory("/nonexistent/decoys");
    EXPECT_GT(store.size(), 5U);
    EXPECT_NE(nullptr, store.find("/.env"));
}

// The decoy directory is operator material. Its README describes the server,
// so it must never be served as a page.
TEST(Decoys, ReadmeInTheDecoyDirectoryIsNotServed) {
    const auto directory =
        std::filesystem::temp_directory_path() / ("arapuca-decoy-" + std::to_string(::getpid()));
    std::filesystem::create_directories(directory);
    {
        std::ofstream(directory / "README.md") << "This is a honeypot.\n";
        std::ofstream(directory / "env.txt") << "DB_PASSWORD=hunter2\n";
    }

    const auto store = DecoyStore::from_directory(directory);
    std::filesystem::remove_all(directory);

    EXPECT_EQ(nullptr, store.find("/README.md"));
    EXPECT_NE(nullptr, store.find("/env.txt"));
}

// A link in the decoy directory is not followed, and a file over the cap is
// not served: either would publish something other than a decoy.
TEST(Decoys, LinksAndOversizedFilesAreNotServed) {
    const auto dir =
        std::filesystem::temp_directory_path() / ("arapuca-decoys-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    const auto secret = dir.parent_path() / ("arapuca-secret-" + std::to_string(::getpid()));
    {
        std::ofstream(secret) << "host secret\n";
        std::ofstream(dir / "plain.txt") << "decoy\n";
        std::ofstream big(dir / "big.txt", std::ios::binary);
        big << std::string(arapuca::limits::kMaxDecoyFileBytes + 1, 'x');
    }
    std::filesystem::create_symlink(secret, dir / "linked.txt");

    const DecoyStore store = DecoyStore::from_directory(dir);
    std::filesystem::remove_all(dir);
    std::filesystem::remove(secret);

    ASSERT_NE(nullptr, store.find("/plain.txt"));
    EXPECT_EQ(nullptr, store.find("/linked.txt"));
    EXPECT_EQ(nullptr, store.find("/big.txt"));
}

// Every path the decoy README promises is served by the built in set, and a
// file that replaces a built in decoy keeps its label and content type.
TEST(Decoys, TheBuiltInSetServesEveryPromisedPath) {
    const DecoyStore store = DecoyStore::from_directory({});
    for (const char* path : {"/credentials", "/docker-compose.yaml", "/.git/HEAD"}) {
        EXPECT_NE(nullptr, store.find(path)) << path;
    }
    EXPECT_EQ("ref: refs/heads/main\n", store.find("/.git/HEAD")->body);
}

TEST(Decoys, AFileKeepsTheBuiltInLabelAndContentType) {
    const auto dir = std::filesystem::temp_directory_path() /
                     ("arapuca-decoy-label-" + std::to_string(::getpid()));
    std::filesystem::create_directories(dir);
    std::ofstream(dir / "backup.sql") << "-- dump\n";
    std::ofstream(dir / "extra.json") << "{}\n";
    const DecoyStore store = DecoyStore::from_directory(dir);
    std::filesystem::remove_all(dir);

    const auto* backup = store.find("/backup.sql");
    ASSERT_NE(nullptr, backup);
    EXPECT_EQ("-- dump\n", backup->body);
    EXPECT_EQ("backup-sql", backup->label);
    EXPECT_EQ("application/sql", backup->content_type);
    const auto* extra = store.find("/extra.json");
    ASSERT_NE(nullptr, extra);
    EXPECT_EQ("application/json", extra->content_type);
    EXPECT_EQ("extra", extra->label);
}

}  // namespace
