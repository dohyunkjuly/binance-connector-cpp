#include "websocket.hpp"

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/dispatch.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/ssl.hpp>

#include <algorithm>
#include <deque>
#include <random>

namespace net {

namespace beast = boost::beast;
namespace websocket = boost::beast::websocket;
using tcp = asio::ip::tcp;
using namespace std::chrono_literals;

namespace {

constexpr auto kAwait = asio::as_tuple(asio::use_awaitable);
constexpr std::size_t kMaxMessageBytes = 64 * 1024 * 1024;

using WsSocket = websocket::stream<beast::ssl_stream<beast::tcp_stream>>;

Error to_error(const boost::system::error_code& ec, std::string_view what) {
    const bool timeout = ec == beast::error::timeout || ec == asio::error::timed_out;
    return Error{timeout ? ErrorCode::Timeout : ErrorCode::Network,
                 std::string(what) + ": " + ec.message()};
}

std::string describe_close(const boost::system::error_code& ec, const WsSocket& ws) {
    if (ec == websocket::error::closed) {
        const auto& r = ws.reason();
        std::string s = "closed by server (code " + std::to_string(r.code);
        if (!r.reason.empty()) s += ", " + std::string(r.reason.data(), r.reason.size());
        return s + ")";
    }
    if (ec == beast::error::timeout) return "connection silent (idle timeout)";
    return ec.message();
}

std::chrono::milliseconds jittered(std::chrono::milliseconds d) {
    thread_local std::minstd_rand rng{std::random_device{}()};
    std::uniform_int_distribution<std::int64_t> dist(d.count() / 2, d.count());
    return std::chrono::milliseconds{dist(rng)};
}

/// Pause between two outgoing messages.
std::chrono::milliseconds spacing_of(const WsOptions& opt) {
    return opt.max_messages_per_second > 0
               ? std::chrono::milliseconds{1000 / opt.max_messages_per_second}
               : 0ms;
}

bool contains(const std::vector<std::string>& v, const std::string& s) {
    return std::find(v.begin(), v.end(), s) != v.end();
}

asio::awaitable<Result<void>> open_ws(WsSocket& ws, const WsEndpoint& ep, const WsOptions& opt,
                                      const bool& stopped) {
    auto ex = co_await asio::this_coro::executor;
    const auto aborted = [&]() -> Result<void> {
        return Error{ErrorCode::Cancelled, "stopped while connecting"};
    };

    tcp::resolver resolver(ex);
    auto [rec, endpoints] = co_await resolver.async_resolve(ep.host, ep.port, kAwait);
    if (stopped) co_return aborted();
    if (rec) co_return to_error(rec, "resolve " + ep.host);

    auto& tcp_stream = beast::get_lowest_layer(ws);
    tcp_stream.expires_after(opt.connect_timeout);
    auto [cec, connected] = co_await tcp_stream.async_connect(endpoints, kAwait);
    if (stopped) co_return aborted();
    if (cec) co_return to_error(cec, "connect " + ep.host);

    if (!SSL_set_tlsext_host_name(ws.next_layer().native_handle(), ep.host.c_str())) {
        co_return Error{ErrorCode::Network, "failed to set TLS SNI for " + ep.host};
    }
    ws.next_layer().set_verify_callback(ssl::host_name_verification(ep.host));
    auto [hec] = co_await ws.next_layer().async_handshake(ssl::stream_base::client, kAwait);
    if (stopped) co_return aborted();
    if (hec) co_return to_error(hec, "TLS handshake with " + ep.host);

    // From here on the WebSocket layer handles timeouts (handshake, idle + keep-alive pings).
    tcp_stream.expires_never();
    websocket::stream_base::timeout to{};
    to.handshake_timeout = opt.connect_timeout;
    to.idle_timeout = opt.idle_timeout;
    to.keep_alive_pings = true;
    ws.set_option(to);
    if (!opt.user_agent.empty()) {
        ws.set_option(websocket::stream_base::decorator(
            [agent = opt.user_agent](websocket::request_type& req) {
                req.set(beast::http::field::user_agent, agent);
            }));
    }
    ws.read_message_max(kMaxMessageBytes);

    const std::string host_header = ep.port == "443" ? ep.host : ep.host + ":" + ep.port;
    auto [wec] = co_await ws.async_handshake(host_header, ep.target, kAwait);
    if (stopped) co_return aborted();
    if (wec) co_return to_error(wec, "WebSocket handshake with " + ep.host + ep.target);
    ws.text(true);
    co_return Result<void>{};
}

}  // namespace

struct WsLink {
    WsLink(asio::any_io_executor ex, ssl::context& tls)
        : ws(ex, tls), wake(ex), lifetime(ex), heartbeat(ex) {}

    WsSocket ws;
    beast::flat_buffer buffer;
    asio::steady_timer wake;      ///< cancelled to wake the writer
    asio::steady_timer lifetime;  ///< max_lifetime watchdog
    asio::steady_timer heartbeat;
    std::deque<std::string> outbox;
    std::chrono::steady_clock::time_point opened_at;
    bool open = false;     ///< handshake complete
    bool closing = false;  ///< close requested; writer sends the close frame
    bool planned = false;  ///< closed on purpose: reconnect without backoff
    bool dead = false;     ///< reader finished

    void send(std::string msg) {
        outbox.push_back(std::move(msg));
        wake.cancel();
    }

    /// Graceful close if open, otherwise abort whatever handshake is in progress.
    void close(bool is_planned) {
        if (dead) return;
        planned = planned || is_planned;
        if (!open) {
            beast::get_lowest_layer(ws).cancel();
            return;
        }
        closing = true;
        wake.cancel();
    }

    /// Next message, with kMessagePadding readable bytes after it. Valid until consume().
    std::pair<std::string_view, std::size_t> message() {
        buffer.prepare(kMessagePadding);
        const auto data = buffer.data();
        return {std::string_view{static_cast<const char*>(data.data()), data.size()},
                data.size() + kMessagePadding};
    }
    void consume() { buffer.consume(buffer.size()); }

    void finish() {
        dead = true;
        wake.cancel();
        lifetime.cancel();
        heartbeat.cancel();
    }
};

namespace {

/// One write at a time (Beast allows one outstanding write), at most one per `spacing`.
asio::awaitable<void> link_writer(std::shared_ptr<WsLink> link, std::chrono::milliseconds spacing) {
    asio::steady_timer pace(link->ws.get_executor());
    for (;;) {
        if (link->dead) co_return;
        if (link->closing) {
            co_await link->ws.async_close(websocket::close_code::normal, kAwait);
            co_return;  // the reader sees the close and finishes
        }
        if (link->outbox.empty()) {
            link->wake.expires_at(asio::steady_timer::time_point::max());
            co_await link->wake.async_wait(kAwait);
            continue;
        }
        std::string msg = std::move(link->outbox.front());
        link->outbox.pop_front();
        auto [ec, n] = co_await link->ws.async_write(asio::buffer(msg), kAwait);
        if (ec) {
            beast::get_lowest_layer(link->ws).cancel();  // make sure the reader notices
            co_return;
        }
        if (spacing.count() > 0) {
            pace.expires_after(spacing);
            co_await pace.async_wait(kAwait);
        }
    }
}

asio::awaitable<void> link_lifetime(std::shared_ptr<WsLink> link, std::chrono::milliseconds max) {
    link->lifetime.expires_after(max);
    auto [ec] = co_await link->lifetime.async_wait(kAwait);
    if (!ec && !link->dead) link->close(true);
}

asio::awaitable<void> link_heartbeat(std::shared_ptr<WsLink> link, std::string text,
                                     std::chrono::milliseconds interval) {
    for (;;) {
        link->heartbeat.expires_after(interval);
        auto [ec] = co_await link->heartbeat.async_wait(kAwait);
        if (ec || link->dead || link->closing) co_return;
        link->send(text);
    }
}

/// The background work of an open link. The lifetime watchdog is separate: who owns the link
/// decides what happens when it is old.
void start_link(const asio::strand<asio::any_io_executor>& strand, std::shared_ptr<WsLink> link,
                const WsOptions& opt) {
    link->open = true;
    link->opened_at = std::chrono::steady_clock::now();
    asio::co_spawn(strand, link_writer(link, spacing_of(opt)), asio::detached);
    if (!opt.heartbeat_text.empty() && opt.heartbeat_interval.count() > 0) {
        asio::co_spawn(strand, link_heartbeat(link, opt.heartbeat_text, opt.heartbeat_interval),
                       asio::detached);
    }
}

}  // namespace

// ---------------------------------------------------------------------------------------------
// WsConnection
// ---------------------------------------------------------------------------------------------

std::shared_ptr<WsConnection> WsConnection::create(asio::any_io_executor ex, ssl::context& tls,
                                                   WsEndpoint endpoint, WsOptions options,
                                                   MessageHandler on_message,
                                                   WsStateHandler on_state) {
    return std::shared_ptr<WsConnection>(new WsConnection(std::move(ex), tls, std::move(endpoint),
                                                          std::move(options), std::move(on_message),
                                                          std::move(on_state)));
}

WsConnection::WsConnection(asio::any_io_executor ex, ssl::context& tls, WsEndpoint endpoint,
                           WsOptions options, MessageHandler on_message, WsStateHandler on_state)
    : strand_(asio::make_strand(ex)),
      tls_(tls),
      endpoint_(std::move(endpoint)),
      options_(std::move(options)),
      on_message_(std::move(on_message)),
      on_state_(std::move(on_state)),
      backoff_timer_(strand_) {}

void WsConnection::start() {
    asio::post(strand_, [self = shared_from_this()] {
        if (self->started_ || self->stopped_) return;
        self->started_ = true;
        asio::co_spawn(self->strand_, run(self), asio::detached);
    });
}

void WsConnection::stop() {
    asio::post(strand_, [self = shared_from_this()] {
        if (self->stopped_) return;
        self->stopped_ = true;
        self->backoff_timer_.cancel();
        if (self->link_) {
            self->link_->close(true);
        } else if (!self->started_) {
            self->set_state(WsState::Stopped, "stopped");  // run() never started: finish here
        }
    });
}

void WsConnection::set_target(std::string target) {
    asio::post(strand_, [self = shared_from_this(), target = std::move(target)]() mutable {
        self->endpoint_.target = std::move(target);
        self->close_current(true);
    });
}

void WsConnection::reconnect() {
    asio::post(strand_, [self = shared_from_this()] { self->close_current(true); });
}

void WsConnection::send(std::string text) {
    // dispatch: a send from one of our own callbacks is queued before the callback returns.
    asio::dispatch(strand_, [self = shared_from_this(), text = std::move(text)]() mutable {
        if (self->link_ && self->state_ == WsState::Open) self->link_->send(std::move(text));
    });
}

void WsConnection::close_current(bool planned) {
    if (link_) {
        link_->close(planned);
    } else {
        backoff_timer_.cancel();  // reconnect now instead of after the backoff
    }
}

void WsConnection::set_state(WsState s, const std::string& reason) {
    if (s == state_) return;
    state_ = s;
    if (on_state_) on_state_(s, reason);
}

asio::awaitable<void> WsConnection::run(std::shared_ptr<WsConnection> self) {
    auto backoff = self->options_.backoff_initial;

    while (!self->stopped_) {
        auto link = std::make_shared<WsLink>(self->strand_, self->tls_);
        self->link_ = link;

        auto opened = co_await open_ws(link->ws, self->endpoint_, self->options_, self->stopped_);
        if (self->stopped_) break;
        std::string reason;
        bool planned = link->planned;
        if (opened) {
            ++self->connections_opened_;
            start_link(self->strand_, link, self->options_);
            if (self->options_.max_lifetime.count() > 0) {
                asio::co_spawn(self->strand_, link_lifetime(link, self->options_.max_lifetime),
                               asio::detached);
            }
            self->set_state(WsState::Open, "");

            for (;;) {
                auto [ec, n] = co_await link->ws.async_read(link->buffer, kAwait);
                if (ec) {
                    reason = describe_close(ec, link->ws);
                    break;
                }
                if (self->stopped_) break;
                if (self->on_message_) {
                    try {
                        self->on_message_(link->message().first);
                    } catch (...) {
                        // A throwing handler must not kill the connection.
                    }
                }
                link->consume();
            }
            planned = link->planned;
            if (planned) reason = "reconnecting (planned)";
            const bool healthy =
                std::chrono::steady_clock::now() - link->opened_at >= self->options_.healthy_after;
            if (healthy) backoff = self->options_.backoff_initial;
            planned = planned || healthy;
        } else {
            reason = opened.error().message;
        }

        link->finish();
        self->link_.reset();
        if (self->stopped_) break;
        self->set_state(WsState::Connecting, reason);

        if (!planned) {
            self->backoff_timer_.expires_after(jittered(backoff));
            co_await self->backoff_timer_.async_wait(kAwait);
            backoff = std::min(backoff * 2, self->options_.backoff_max);
        }
    }

    if (self->link_) {
        self->link_->finish();
        self->link_.reset();
    }
    self->set_state(WsState::Stopped, "stopped");
}

// ---------------------------------------------------------------------------------------------
// WsSubscriptions
// ---------------------------------------------------------------------------------------------

std::shared_ptr<WsSubscriptions> WsSubscriptions::create(asio::any_io_executor ex,
                                                         ssl::context& tls, WsEndpoint endpoint,
                                                         WsOptions options, WsProtocol protocol,
                                                         MessageHandler on_message,
                                                         WsStateHandler on_state) {
    auto self = std::shared_ptr<WsSubscriptions>(
        new WsSubscriptions(std::move(protocol), std::move(on_message), std::move(on_state)));
    // weak: the connection must not keep its owner alive.
    std::weak_ptr<WsSubscriptions> weak = self;
    self->conn_ = WsConnection::create(
        std::move(ex), tls, std::move(endpoint), std::move(options),
        [weak](std::string_view msg) {
            if (auto s = weak.lock()) s->on_conn_message(msg);
        },
        [weak](WsState st, const std::string& reason) {
            if (auto s = weak.lock()) s->on_conn_state(st, reason);
        });
    return self;
}

WsSubscriptions::WsSubscriptions(WsProtocol protocol, MessageHandler on_message,
                                 WsStateHandler on_state)
    : protocol_(std::move(protocol)),
      on_message_(std::move(on_message)),
      on_state_(std::move(on_state)) {}

WsSubscriptions::~WsSubscriptions() {
    if (conn_) conn_->stop();
}

void WsSubscriptions::start() { conn_->start(); }

void WsSubscriptions::stop() {
    asio::post(conn_->executor(), [self = shared_from_this()] {
        self->stopped_ = true;
        self->conn_->stop();
    });
}

void WsSubscriptions::reconnect() { conn_->reconnect(); }

void WsSubscriptions::subscribe(std::vector<std::string> topics, DoneHandler done) {
    asio::post(conn_->executor(), [self = shared_from_this(), topics = std::move(topics),
                                   done = std::move(done)]() mutable {
        auto fail = [&](Error e) {
            if (done) done(std::move(e));
        };
        if (self->stopped_) return fail({ErrorCode::Cancelled, "stopped"});

        const auto& proto = self->protocol_;
        std::vector<std::string> fresh;
        for (const auto& t : topics) {
            if (proto.valid_topic && !proto.valid_topic(t)) {
                return fail({ErrorCode::InvalidArgument, "invalid topic '" + t + "'"});
            }
            if (!self->wanted_.contains(t) && !contains(fresh, t)) fresh.push_back(t);
        }
        if (proto.max_topics > 0 && self->wanted_.size() + fresh.size() > proto.max_topics) {
            return fail({ErrorCode::InvalidArgument, "too many topics on one connection (max " +
                                                         std::to_string(proto.max_topics) + ")"});
        }

        if (fresh.empty()) {
            // Already wanted. Done now if confirmed, otherwise when the pending answer arrives.
            for (auto& r : self->in_flight_) {
                if (!r->subscribe || r->initial) continue;
                for (const auto& t : topics) {
                    if (!contains(r->waiting, t)) continue;
                    r->done = [prev = std::move(r->done),
                               done = std::move(done)](Result<void> res) {
                        if (prev) prev(res);
                        if (done) done(std::move(res));
                    };
                    return;
                }
            }
            if (done) done(Result<void>{});
            return;
        }

        self->wanted_.insert(fresh.begin(), fresh.end());
        self->topic_count_ = self->wanted_.size();
        auto r = std::make_shared<Request>();
        r->waiting = std::move(fresh);
        r->subscribe = true;
        r->done = std::move(done);
        if (self->connected_) {
            self->send_request(std::move(r));
        } else {
            self->queued_.push_back(std::move(r));
        }
    });
}

void WsSubscriptions::unsubscribe(std::vector<std::string> topics, DoneHandler done) {
    asio::post(conn_->executor(), [self = shared_from_this(), topics = std::move(topics),
                                   done = std::move(done)]() mutable {
        std::vector<std::string> removed;
        for (auto& t : topics) {
            if (self->wanted_.erase(t)) {
                self->confirmed_.erase(t);
                removed.push_back(std::move(t));
            }
        }
        for (auto& q : self->queued_) {
            std::erase_if(q->waiting, [&](const std::string& t) { return contains(removed, t); });
        }
        self->topic_count_ = self->wanted_.size();

        if (!removed.empty() && self->connected_) {
            auto r = std::make_shared<Request>();
            r->waiting = std::move(removed);
            r->done = std::move(done);
            self->send_request(std::move(r));
        } else if (done) {
            done(Result<void>{});
        }
    });
}

void WsSubscriptions::set_state(WsState s, const std::string& reason) {
    if (s == state_) return;
    state_ = s;
    if (on_state_) on_state_(s, reason);
}

void WsSubscriptions::on_conn_state(WsState s, const std::string& reason) {
    switch (s) {
        case WsState::Open:
            connected_ = true;
            on_connected();
            break;
        case WsState::Connecting:
            connected_ = false;
            on_disconnected();
            set_state(WsState::Connecting, reason);
            break;
        case WsState::Stopped: {
            connected_ = false;
            stopped_ = true;
            on_disconnected();
            auto queued = std::move(queued_);
            queued_.clear();
            for (auto& q : queued) {
                if (q->done) q->done(Error{ErrorCode::Cancelled, "stopped"});
            }
            set_state(WsState::Stopped, reason);
            break;
        }
    }
}

void WsSubscriptions::on_conn_message(std::string_view msg) {
    WsMessageKind kind = WsMessageKind::Data;
    WsAck ack;
    if (protocol_.classify) kind = protocol_.classify(msg, ack);
    switch (kind) {
        case WsMessageKind::Data:
            if (on_message_) on_message_(msg);
            break;
        case WsMessageKind::Ack: handle_ack(std::move(ack)); break;
        case WsMessageKind::Ignore: break;
    }
}

void WsSubscriptions::on_connected() {
    // Restore what the server had confirmed before. Open once that is answered.
    if (!confirmed_.empty()) {
        auto r = std::make_shared<Request>();
        r->waiting.assign(confirmed_.begin(), confirmed_.end());
        r->subscribe = true;
        r->initial = true;
        send_request(std::move(r));
    } else {
        set_state(WsState::Open, "");
    }
    // New subscriptions made while disconnected go separately, so a bad topic cannot spoil the
    // restore of the confirmed ones.
    auto queued = std::move(queued_);
    queued_.clear();
    for (auto& q : queued) {
        if (q->waiting.empty()) {
            finish(q);
        } else {
            send_request(std::move(q));
        }
    }
}

void WsSubscriptions::on_disconnected() {
    // Unanswered requests: subscribes are retried on the next connection, unsubscribes are
    // already effective (the next connection does not resubscribe them).
    auto in_flight = std::move(in_flight_);
    in_flight_.clear();
    sent_.clear();
    for (auto& r : in_flight) {
        if (r->initial) continue;
        if (r->subscribe) {
            std::erase_if(r->waiting, [&](const std::string& t) { return !wanted_.contains(t); });
            queued_.push_back(std::move(r));
        } else if (r->done) {
            r->done(Result<void>{});
        }
    }
}

void WsSubscriptions::send_request(RequestPtr r) {
    in_flight_.push_back(r);
    const std::vector<std::string> topics = r->waiting;  // settle() edits r->waiting
    const std::size_t per_message =
        protocol_.max_topics_per_message > 0 ? protocol_.max_topics_per_message : topics.size();
    for (std::size_t i = 0; i < topics.size(); i += per_message) {
        const auto first = topics.begin() + static_cast<std::ptrdiff_t>(i);
        const auto last =
            topics.begin() + static_cast<std::ptrdiff_t>(std::min(i + per_message, topics.size()));
        std::vector<std::string> part(first, last);
        const std::uint64_t id = next_id_++;
        conn_->send(protocol_.encode(r->subscribe, part, id));
        if (protocol_.expects_acks) sent_.emplace(id, Sent{r, std::move(part)});
    }
    if (!protocol_.expects_acks) settle(r, topics, Result<void>{});
}

void WsSubscriptions::handle_ack(WsAck ack) {
    if (ack.id) {
        auto it = sent_.find(*ack.id);
        if (it == sent_.end()) return;
        Sent sent = std::move(it->second);
        sent_.erase(it);
        settle(sent.request, sent.topics, ack.result);
        return;
    }
    if (ack.topics.empty()) {
        if (in_flight_.empty()) return;
        const RequestPtr r = in_flight_.front();
        const std::vector<std::string> all = r->waiting;
        settle(r, all, ack.result);
        return;
    }
    for (const auto& t : ack.topics) {
        auto it = std::find_if(in_flight_.begin(), in_flight_.end(),
                               [&](const RequestPtr& r) { return contains(r->waiting, t); });
        if (it == in_flight_.end()) continue;
        const RequestPtr r = *it;  // settle() may remove it from in_flight_
        settle(r, {t}, ack.result);
    }
}

void WsSubscriptions::settle(const RequestPtr& r, const std::vector<std::string>& topics,
                             const Result<void>& result) {
    for (const auto& t : topics) {
        auto it = std::find(r->waiting.begin(), r->waiting.end(), t);
        if (it == r->waiting.end()) continue;
        r->waiting.erase(it);
        if (!r->subscribe) continue;
        if (result) {
            if (wanted_.contains(t)) confirmed_.insert(t);
        } else if (!r->initial && !confirmed_.contains(t)) {
            wanted_.erase(t);  // refused: forget it, so it is not retried on every reconnect
        }
    }
    if (!result && !r->error) r->error = result.error();
    if (!r->waiting.empty()) return;

    topic_count_ = wanted_.size();
    std::erase(in_flight_, r);
    std::erase_if(sent_, [&](const auto& kv) { return kv.second.request == r; });
    finish(r);
}

void WsSubscriptions::finish(const RequestPtr& r) {
    if (r->initial) {
        set_state(WsState::Open,
                  r->error ? "restoring subscriptions failed: " + r->error->message : "");
    }
    if (auto done = std::move(r->done)) {
        done(r->error ? Result<void>{*r->error} : Result<void>{});
    }
}

// ---------------------------------------------------------------------------------------------
// WsRpc
// ---------------------------------------------------------------------------------------------

struct WsRpc::Session : WsLink {
    using WsLink::WsLink;
    bool draining = false;  ///< replaced by a newer session; close once pending is empty
    std::unordered_map<std::uint64_t, std::shared_ptr<Pending>> pending;
};

struct WsRpc::Pending {
    explicit Pending(asio::any_io_executor ex) : timer(ex) {}
    asio::steady_timer timer;  ///< expires = timeout; cancelled = result is set
    std::optional<Result<std::string>> result;
};

std::shared_ptr<WsRpc> WsRpc::create(asio::any_io_executor ex, ssl::context& tls,
                                     WsEndpoint endpoint, WsOptions options,
                                     std::chrono::milliseconds request_timeout, IdReader read_id,
                                     WsStateHandler on_state) {
    return std::shared_ptr<WsRpc>(new WsRpc(std::move(ex), tls, std::move(endpoint),
                                            std::move(options), request_timeout, std::move(read_id),
                                            std::move(on_state)));
}

WsRpc::WsRpc(asio::any_io_executor ex, ssl::context& tls, WsEndpoint endpoint, WsOptions options,
             std::chrono::milliseconds request_timeout, IdReader read_id, WsStateHandler on_state)
    : strand_(asio::make_strand(ex)),
      tls_(tls),
      endpoint_(std::move(endpoint)),
      options_(std::move(options)),
      request_timeout_(request_timeout),
      read_id_(std::move(read_id)),
      on_state_(std::move(on_state)),
      maintain_timer_(strand_) {}

void WsRpc::start() {
    asio::post(strand_, [self = shared_from_this()] {
        if (self->started_ || self->stopped_) return;
        self->started_ = true;
        asio::co_spawn(self->strand_, maintain(self), asio::detached);
    });
}

void WsRpc::stop() {
    asio::post(strand_, [self = shared_from_this()] {
        if (self->stopped_) return;
        self->stopped_ = true;
        self->open_ = false;
        self->maintain_timer_.cancel();
        if (self->connecting_) self->connecting_->close(true);
        for (auto& s : self->live_) s->close(true);
        if (!self->started_) self->set_state(WsState::Stopped, "stopped");
    });
}

void WsRpc::set_state(WsState st, const std::string& reason) {
    if (st == state_) return;
    state_ = st;
    if (on_state_) on_state_(st, reason);
}

void WsRpc::request(Encoder build, Callback cb) {
    asio::co_spawn(strand_, run_with_callback(shared_from_this(), std::move(build), std::move(cb)),
                   asio::detached);
}

asio::awaitable<void> WsRpc::run_with_callback(std::shared_ptr<WsRpc> self, Encoder build,
                                               Callback cb) {
    auto r = co_await guarded(self, std::move(build));
    if (cb) cb(std::move(*r));
}

asio::awaitable<std::optional<Result<std::string>>> WsRpc::guarded(std::shared_ptr<WsRpc> self,
                                                                   Encoder build) {
    try {
        co_return co_await do_request(std::move(self), std::move(build));
    } catch (const std::exception& e) {
        co_return Result<std::string>{Error{ErrorCode::Internal, e.what()}};
    }
}

asio::awaitable<Result<std::string>> WsRpc::co_request(Encoder build) {
    // Runs on our strand, resumes the caller on its executor. optional<>: co_spawn needs a
    // default-constructible result type.
    auto r = co_await asio::co_spawn(strand_, guarded(shared_from_this(), std::move(build)),
                                     asio::use_awaitable);
    co_return std::move(*r);
}

asio::awaitable<Result<std::string>> WsRpc::do_request(std::shared_ptr<WsRpc> self, Encoder build) {
    if (!self->current_) {
        if (self->stopped_) co_return Error{ErrorCode::Cancelled, "stopped"};
        co_return Error{ErrorCode::Network, "WebSocket not connected"};
    }

    auto s = self->current_;
    const std::uint64_t id = self->next_id_++;
    std::string msg = build(id);

    auto pending = std::make_shared<Pending>(self->strand_);
    pending->timer.expires_after(self->request_timeout_);
    s->pending.emplace(id, pending);
    s->send(std::move(msg));

    co_await pending->timer.async_wait(kAwait);
    if (pending->result) co_return std::move(*pending->result);

    s->pending.erase(id);
    self->close_if_drained(*s);
    co_return Error{ErrorCode::Timeout, "no response within " +
                                            std::to_string(self->request_timeout_.count()) +
                                            " ms; outcome unknown"};
}

void WsRpc::close_if_drained(Session& s) {
    if (s.draining && s.pending.empty()) s.close(true);
}

void WsRpc::handle_message(Session& s, std::string_view msg) {
    std::optional<std::uint64_t> id;
    try {
        if (read_id_) id = read_id_(msg);
    } catch (...) {
        // A throwing reader must not kill the connection.
    }
    if (!id) return;
    auto it = s.pending.find(*id);
    if (it == s.pending.end()) return;  // answer to a request that already timed out

    auto pending = std::move(it->second);
    s.pending.erase(it);
    pending->result = std::string(msg);
    pending->timer.cancel();
    close_if_drained(s);
}

asio::awaitable<void> WsRpc::read_loop(std::shared_ptr<WsRpc> self, std::shared_ptr<Session> s) {
    std::string reason;
    for (;;) {
        auto [ec, n] = co_await s->ws.async_read(s->buffer, kAwait);
        if (ec) {
            reason = describe_close(ec, s->ws);
            break;
        }
        self->handle_message(*s, s->message().first);
        s->consume();
    }

    s->finish();
    for (auto& [id, p] : s->pending) {
        p->result = self->stopped_
                        ? Error{ErrorCode::Cancelled, "stopped"}
                        : Error{ErrorCode::Timeout, "connection lost before the response (" +
                                                        reason + "); outcome unknown"};
        p->timer.cancel();
    }
    s->pending.clear();
    std::erase(self->live_, s);

    if (self->current_ == s) {
        self->current_.reset();
        self->open_ = false;
        if (!self->stopped_) self->set_state(WsState::Connecting, reason);
        self->maintain_timer_.cancel();  // reconnect
    }
}

asio::awaitable<void> WsRpc::maintain(std::shared_ptr<WsRpc> self) {
    auto backoff = self->options_.backoff_initial;
    /// 0 = until the timer is cancelled.
    auto wait = [&](std::chrono::milliseconds d) -> asio::awaitable<void> {
        if (d.count() > 0) {
            self->maintain_timer_.expires_after(d);
        } else {
            self->maintain_timer_.expires_at(asio::steady_timer::time_point::max());
        }
        co_await self->maintain_timer_.async_wait(kAwait);
    };

    while (!self->stopped_) {
        auto s = std::make_shared<Session>(self->strand_, self->tls_);
        self->connecting_ = s;
        auto opened = co_await open_ws(s->ws, self->endpoint_, self->options_, self->stopped_);
        self->connecting_.reset();
        if (self->stopped_) break;

        if (!opened) {
            // During a rotation the old session keeps serving; just try again later.
            if (!self->current_) self->set_state(WsState::Connecting, opened.error().message);
            co_await wait(jittered(backoff));
            backoff = std::min(backoff * 2, self->options_.backoff_max);
            continue;
        }

        ++self->connections_opened_;
        start_link(self->strand_, s, self->options_);
        asio::co_spawn(self->strand_, read_loop(self, s), asio::detached);
        self->live_.push_back(s);

        // Make before break: new requests go to the new session; the old one finishes the
        // requests it already sent, then closes.
        if (auto old = std::exchange(self->current_, s)) {
            old->draining = true;
            self->close_if_drained(*old);
        }
        self->open_ = true;
        self->set_state(WsState::Open, "");

        // Until max_lifetime is reached; cancelled early if the session is lost.
        co_await wait(self->options_.max_lifetime);
        if (self->stopped_) break;
        if (self->current_ != s) {
            const bool healthy =
                std::chrono::steady_clock::now() - s->opened_at >= self->options_.healthy_after;
            if (healthy) {
                backoff = self->options_.backoff_initial;
            } else {
                co_await wait(jittered(backoff));
                backoff = std::min(backoff * 2, self->options_.backoff_max);
            }
        }
        // else: lifetime reached; loop opens the replacement while s keeps serving.
    }

    self->open_ = false;
    for (auto& s : self->live_) s->close(true);
    self->set_state(WsState::Stopped, "stopped");
}

}  // namespace net
