#pragma once

// HTTPS transport: pooled keep-alive connections, timeouts, gzip. Plus a RateLimiter the caller
// can consult before sending. Knows nothing about any particular server's API: endpoints,
// signing, what a request costs and how the server reports usage are all the caller's business.

#include "result.hpp"

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/beast/http/verb.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace net {

namespace asio = boost::asio;
namespace ssl = boost::asio::ssl;
namespace http = boost::beast::http;

/// TLS client context that verifies servers against the OS trust store.
ssl::context make_tls_context();

/// Fails on corrupt input or output larger than max_size.
Result<std::string> gunzip(std::string_view in, std::size_t max_size);

/// At most `max` units of `bucket` per `interval`. What a bucket counts is up to the caller.
struct RateLimit {
    std::chrono::milliseconds interval;
    int max = 0;
    int bucket = 0;
};

/// What one request uses up.
struct RateCost {
    int bucket = 0;
    int units = 1;
};

/// Counts usage per key (e.g. a host) in fixed windows aligned to the clock. The caller asks
/// reserve() before sending and may correct the counts with what the server reports.
/// Thread-safe.
class RateLimiter {
public:
    using TimePoint = std::chrono::system_clock::time_point;

    /// safety: use at most this fraction of each limit, leaving room for clock skew.
    explicit RateLimiter(double safety = 0.9) : safety_(safety) {}

    void set_limits(const std::string& key, std::vector<RateLimit> limits);

    /// 0ms = reserved, go now; >0 = nothing reserved, call again after waiting that long;
    /// error = would have to wait longer than max_wait (RateLimited), or blocked (see block()).
    /// Limits on buckets that `costs` does not mention are left alone.
    Result<std::chrono::milliseconds> reserve(const std::string& key,
                                              const std::vector<RateCost>& costs, TimePoint now,
                                              std::chrono::milliseconds max_wait);

    /// The server says this much of a window is used. Within one window our own count is never
    /// lowered (it may include requests still in flight).
    void set_used(const std::string& key, int bucket, std::chrono::milliseconds interval, int used,
                  TimePoint now);

    /// Nothing may be sent until `until`. Meanwhile reserve() answers with the time left if
    /// `may_wait` and it fits in max_wait, otherwise with `error` (the time left is appended to
    /// its message).
    void block(const std::string& key, TimePoint until, Error error, bool may_wait);

    /// 0 if the window is not configured.
    int used(const std::string& key, std::chrono::milliseconds interval, int bucket,
             TimePoint now) const;

private:
    struct Window {
        RateLimit limit;
        std::int64_t index = -1;  ///< which clock-aligned window `used` belongs to
        int used = 0;
    };
    struct KeyState {
        std::vector<Window> windows;
        TimePoint blocked_until{};
        Error blocked_error;
        bool blocked_may_wait = true;
    };

    double safety_;
    mutable std::mutex mu_;
    std::unordered_map<std::string, KeyState> keys_;
};

struct HttpRequest {
    http::verb method = http::verb::get;
    std::string host;
    std::string target;  ///< path + query
    std::string body;
    std::string content_type = "application/x-www-form-urlencoded";  ///< sent with a body
    std::vector<std::pair<std::string, std::string>> headers;
    bool idempotent = true;  ///< false = never resend once it may have reached the server
};

struct HttpResponse {
    unsigned status = 0;
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;  ///< names in lower case
};

struct HttpOptions {
    std::chrono::milliseconds timeout{10'000};  ///< per step: connect, send, receive
    std::string user_agent;                     ///< empty = no User-Agent header
};

class HttpClient : public std::enable_shared_from_this<HttpClient> {
public:
    using Callback = std::function<void(Result<HttpResponse>)>;

    static std::shared_ptr<HttpClient> create(asio::any_io_executor ex, ssl::context& tls,
                                              HttpOptions options);

    /// Send a request; cb runs on an IO thread. HTTP error statuses (4xx/5xx) are returned as
    /// responses for the caller to interpret.
    void request(HttpRequest req, Callback cb);

    asio::awaitable<Result<HttpResponse>> co_request(HttpRequest req);

    void close_idle();

    std::uint64_t connections_opened() const noexcept { return connections_opened_; }

    struct Connection;

private:
    HttpClient(asio::any_io_executor ex, ssl::context& tls, HttpOptions options);

    static asio::awaitable<void> run_with_callback(std::shared_ptr<HttpClient> self,
                                                   HttpRequest req, Callback cb);
    asio::awaitable<Result<std::unique_ptr<Connection>>> connect(const std::string& host);
    std::unique_ptr<Connection> take_idle(const std::string& host);
    void return_idle(const std::string& host, std::unique_ptr<Connection> conn);

    asio::any_io_executor ex_;
    ssl::context& tls_;
    HttpOptions options_;

    std::mutex pool_mu_;
    std::unordered_map<std::string, std::vector<std::unique_ptr<Connection>>> idle_;
    std::atomic<std::uint64_t> connections_opened_{0};
};

}  // namespace net
