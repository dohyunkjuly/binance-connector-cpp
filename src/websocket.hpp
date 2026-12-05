#pragma once

// WebSocket transport, three layers:
//   WsConnection     one connection kept alive: reconnects, pings, optional lifetime rotation.
//   WsSubscriptions  topic subscriptions on top of a WsConnection, restored after reconnects.
//   WsRpc            request/response over a connection, matched by id.
// None of them knows a particular server's message format: the caller supplies small functions
// that build and recognise messages.
// Each object runs on its own strand (callbacks serialized, on an IO thread); public methods
// may be called from any thread.

#include "http.hpp"
#include "result.hpp"

#include <boost/asio/any_io_executor.hpp>
#include <boost/asio/awaitable.hpp>
#include <boost/asio/ssl/context.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/strand.hpp>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace net {

/// Messages handed to callbacks have this many readable bytes past their end, so they can be
/// parsed in place by parsers that need padding.
inline constexpr std::size_t kMessagePadding = 64;

struct WsEndpoint {
    std::string host;
    std::string port = "443";
    std::string target;
};

struct WsOptions {
    std::chrono::milliseconds connect_timeout{10'000};  ///< TCP + TLS + WS handshake
    /// No frame at all for half of this -> we ping; for all of it -> connection is dead.
    std::chrono::milliseconds idle_timeout{30'000};
    /// Reconnect on our own terms after this long, for servers that drop old connections.
    /// 0 = never.
    std::chrono::milliseconds max_lifetime{0};
    std::chrono::milliseconds backoff_initial{500};
    std::chrono::milliseconds backoff_max{30'000};
    /// A connection that lived at least this long reconnects at once instead of backing off.
    std::chrono::milliseconds healthy_after{10'000};
    /// Outgoing messages per second. 0 = unlimited.
    int max_messages_per_second = 0;
    /// For servers that want a ping as a text message: sent every heartbeat_interval while
    /// connected. Empty text or 0 interval = none. The server's answers arrive like any message.
    std::string heartbeat_text;
    std::chrono::milliseconds heartbeat_interval{0};
    std::string user_agent;  ///< empty = no User-Agent header
};

enum class WsState {
    Connecting,  ///< also while reconnecting after a lost connection
    Open,        ///< WsSubscriptions: once earlier subscriptions are restored
    Stopped,     ///< stop() called; last state callback
};

using WsStateHandler = std::function<void(WsState, const std::string& reason)>;

struct WsLink;

// ---------------------------------------------------------------------------------------------
// WsConnection
// ---------------------------------------------------------------------------------------------

class WsConnection : public std::enable_shared_from_this<WsConnection> {
public:
    using MessageHandler = std::function<void(std::string_view msg)>;  ///< see kMessagePadding

    /// on_state fires Open after every (re)connect, Connecting when the connection is lost.
    static std::shared_ptr<WsConnection> create(asio::any_io_executor ex, ssl::context& tls,
                                                WsEndpoint endpoint, WsOptions options,
                                                MessageHandler on_message, WsStateHandler on_state);

    void start();
    /// Close and stop reconnecting. Fires WsState::Stopped once; no callbacks after that.
    void stop();

    /// Reconnects with the new target.
    void set_target(std::string target);
    void reconnect();
    /// Dropped if not connected.
    void send(std::string text);

    std::uint64_t connections_opened() const noexcept { return connections_opened_; }
    /// The strand every callback runs on.
    asio::any_io_executor executor() const { return strand_; }

private:
    WsConnection(asio::any_io_executor ex, ssl::context& tls, WsEndpoint endpoint,
                 WsOptions options, MessageHandler on_message, WsStateHandler on_state);

    static asio::awaitable<void> run(std::shared_ptr<WsConnection> self);
    void close_current(bool planned);
    void set_state(WsState s, const std::string& reason);

    // Everything below is touched only on strand_.
    asio::strand<asio::any_io_executor> strand_;
    ssl::context& tls_;
    WsEndpoint endpoint_;
    WsOptions options_;
    MessageHandler on_message_;
    WsStateHandler on_state_;

    bool started_ = false;
    bool stopped_ = false;
    WsState state_ = WsState::Connecting;
    std::shared_ptr<WsLink> link_;
    asio::steady_timer backoff_timer_;

    std::atomic<std::uint64_t> connections_opened_{0};
};

// ---------------------------------------------------------------------------------------------
// WsSubscriptions
// ---------------------------------------------------------------------------------------------

enum class WsMessageKind {
    Data,    ///< goes to on_message
    Ack,     ///< answer to a subscribe / unsubscribe message; see WsAck
    Ignore,  ///< dropped (e.g. the answer to a heartbeat)
};

/// Which subscribe / unsubscribe message the server answered, and how.
struct WsAck {
    std::optional<std::uint64_t> id;  ///< the id given to encode(), if the server echoes it
    /// Without an id: the topics this answer is about. Without both: the oldest unanswered
    /// message.
    std::vector<std::string> topics;
    Result<void> result;  ///< an Error = the server refused
};

/// The server's subscription messages. Topics are opaque strings to WsSubscriptions.
struct WsProtocol {
    /// The text message that (un)subscribes `topics`. `id` is unique per message.
    std::function<std::string(bool subscribe, const std::vector<std::string>& topics,
                              std::uint64_t id)>
        encode;
    /// What an incoming message is; fills `ack` for WsMessageKind::Ack. msg has kMessagePadding
    /// readable bytes after it. Not set = everything is Data.
    std::function<WsMessageKind(std::string_view msg, WsAck& ack)> classify;
    /// Checked before anything is sent. Not set = every topic is accepted.
    std::function<bool(std::string_view topic)> valid_topic;
    std::size_t max_topics = 0;              ///< per connection; 0 = unlimited
    std::size_t max_topics_per_message = 0;  ///< longer lists are split; 0 = unlimited
    bool expects_acks = true;  ///< false = the server never answers: sent counts as confirmed
};

class WsSubscriptions : public std::enable_shared_from_this<WsSubscriptions> {
public:
    using MessageHandler = WsConnection::MessageHandler;
    using DoneHandler = std::function<void(Result<void>)>;

    static std::shared_ptr<WsSubscriptions> create(asio::any_io_executor ex, ssl::context& tls,
                                                   WsEndpoint endpoint, WsOptions options,
                                                   WsProtocol protocol, MessageHandler on_message,
                                                   WsStateHandler on_state);
    ~WsSubscriptions();

    void start();
    /// Close and stop reconnecting. Fires WsState::Stopped once; no callbacks after that.
    void stop();

    /// done fires once the server confirms (after reconnecting if down). Subscriptions persist
    /// across reconnects. Exceeding max_topics -> InvalidArgument.
    void subscribe(std::vector<std::string> topics, DoneHandler done = {});
    void unsubscribe(std::vector<std::string> topics, DoneHandler done = {});

    void reconnect();

    std::size_t topic_count() const noexcept { return topic_count_; }
    std::uint64_t connections_opened() const noexcept { return conn_->connections_opened(); }

private:
    WsSubscriptions(WsProtocol protocol, MessageHandler on_message, WsStateHandler on_state);

    /// One subscribe() / unsubscribe() call, or the restore after a reconnect.
    struct Request {
        std::vector<std::string> waiting;  ///< topics the server has not answered yet
        bool subscribe = false;
        bool initial = false;        ///< the restore after connecting; gates WsState::Open
        std::optional<Error> error;  ///< the first refusal
        DoneHandler done;
    };
    using RequestPtr = std::shared_ptr<Request>;
    /// One message sent for a request (a request is split by max_topics_per_message).
    struct Sent {
        RequestPtr request;
        std::vector<std::string> topics;
    };

    void on_conn_state(WsState s, const std::string& reason);
    void on_conn_message(std::string_view msg);
    void on_connected();
    void on_disconnected();
    void send_request(RequestPtr r);
    void handle_ack(WsAck ack);
    void settle(const RequestPtr& r, const std::vector<std::string>& topics,
                const Result<void>& result);
    void finish(const RequestPtr& r);
    void set_state(WsState s, const std::string& reason);

    WsProtocol protocol_;
    MessageHandler on_message_;
    WsStateHandler on_state_;
    std::shared_ptr<WsConnection> conn_;  ///< set once in create()

    // Everything below is touched only on conn_'s strand.
    bool stopped_ = false;
    bool connected_ = false;
    WsState state_ = WsState::Connecting;

    std::set<std::string> wanted_;                  ///< everything subscribed to
    std::set<std::string> confirmed_;               ///< acked by the server at least once
    std::vector<RequestPtr> queued_;                ///< subscribe() calls waiting for a connection
    std::vector<RequestPtr> in_flight_;             ///< sent and not fully answered, oldest first
    std::unordered_map<std::uint64_t, Sent> sent_;  ///< by message id
    std::uint64_t next_id_ = 1;

    std::atomic<std::size_t> topic_count_{0};
};

// ---------------------------------------------------------------------------------------------
// WsRpc
// ---------------------------------------------------------------------------------------------

class WsRpc : public std::enable_shared_from_this<WsRpc> {
public:
    /// Builds the text message of one request. `id` is unique per request and must be in the
    /// message in a way the server echoes back.
    using Encoder = std::function<std::string(std::uint64_t id)>;
    /// The request id an incoming message answers, or nullopt if it is not an answer (such
    /// messages are dropped). msg has kMessagePadding readable bytes after it.
    using IdReader = std::function<std::optional<std::uint64_t>(std::string_view msg)>;
    using Callback = std::function<void(Result<std::string>)>;  ///< the answer, as received

    static std::shared_ptr<WsRpc> create(asio::any_io_executor ex, ssl::context& tls,
                                         WsEndpoint endpoint, WsOptions options,
                                         std::chrono::milliseconds request_timeout,
                                         IdReader read_id, WsStateHandler on_state);

    void start();
    void stop();

    bool is_open() const noexcept { return open_; }

    /// Send a request; cb runs on an IO thread. The errors tell whether it may have arrived:
    ///   Network   - NOT sent (not connected). Safe to retry elsewhere.
    ///   Timeout   - sent, but no answer (timed out or connection lost). Outcome unknown.
    ///   Cancelled - stop() was called.
    /// Whatever the server answers, errors included, is returned as text for the caller to
    /// interpret.
    void request(Encoder build, Callback cb);
    /// Coroutine form of request(); may be awaited from any executor.
    asio::awaitable<Result<std::string>> co_request(Encoder build);

    std::uint64_t connections_opened() const noexcept { return connections_opened_; }

    struct Session;
    struct Pending;

private:
    WsRpc(asio::any_io_executor ex, ssl::context& tls, WsEndpoint endpoint, WsOptions options,
          std::chrono::milliseconds request_timeout, IdReader read_id, WsStateHandler on_state);

    static asio::awaitable<void> maintain(std::shared_ptr<WsRpc> self);
    static asio::awaitable<void> read_loop(std::shared_ptr<WsRpc> self, std::shared_ptr<Session> s);
    static asio::awaitable<Result<std::string>> do_request(std::shared_ptr<WsRpc> self,
                                                           Encoder build);
    static asio::awaitable<std::optional<Result<std::string>>> guarded(std::shared_ptr<WsRpc> self,
                                                                       Encoder build);
    static asio::awaitable<void> run_with_callback(std::shared_ptr<WsRpc> self, Encoder build,
                                                   Callback cb);
    void handle_message(Session& s, std::string_view msg);
    void close_if_drained(Session& s);
    void set_state(WsState st, const std::string& reason);

    // Everything below is touched only on strand_.
    asio::strand<asio::any_io_executor> strand_;
    ssl::context& tls_;
    WsEndpoint endpoint_;
    WsOptions options_;
    std::chrono::milliseconds request_timeout_;
    IdReader read_id_;
    WsStateHandler on_state_;

    bool started_ = false;
    bool stopped_ = false;
    WsState state_ = WsState::Connecting;
    std::shared_ptr<Session> current_;            ///< receives new requests
    std::shared_ptr<Session> connecting_;         ///< being opened (initial, reconnect or rotation)
    std::vector<std::shared_ptr<Session>> live_;  ///< current + draining sessions
    asio::steady_timer maintain_timer_;  ///< wakes maintain(): lifetime, lost connection, stop
    std::uint64_t next_id_ = 1;

    std::atomic<bool> open_{false};
    std::atomic<std::uint64_t> connections_opened_{0};
};

}  // namespace net
