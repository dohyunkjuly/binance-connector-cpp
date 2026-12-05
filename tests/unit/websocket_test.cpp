#include "websocket.hpp"

#include <binance/types.hpp>

#include <gtest/gtest.h>

#include <boost/asio/as_tuple.hpp>
#include <boost/asio/co_spawn.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <boost/asio/use_awaitable.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/ssl.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/beast/websocket/ssl.hpp>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <charconv>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

using namespace net;
using namespace std::chrono_literals;

namespace beast = boost::beast;
namespace websocket = boost::beast::websocket;
using tcp = boost::asio::ip::tcp;

namespace {

constexpr auto kAwait = asio::as_tuple(asio::use_awaitable);
using ServerWs = websocket::stream<beast::ssl_stream<beast::tcp_stream>>;

// --- Self-signed certificate for "localhost", generated in memory ------------------------------

struct TestCert {
    EVP_PKEY* key = nullptr;
    X509* cert = nullptr;

    TestCert() {
        key = EVP_EC_gen("P-256");
        cert = X509_new();
        X509_set_version(cert, 2);
        ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
        X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
        X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
        X509_set_pubkey(cert, key);
        X509_NAME* name = X509_get_subject_name(cert);
        X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                   reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
        X509_set_issuer_name(cert, name);
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
        X509_EXTENSION* ext =
            X509V3_EXT_conf_nid(nullptr, &ctx, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");
        X509_add_ext(cert, ext, -1);
        X509_EXTENSION_free(ext);
        X509_sign(cert, key, EVP_sha256());
    }
    ~TestCert() {
        X509_free(cert);
        EVP_PKEY_free(key);
    }
};

const TestCert& test_cert() {
    static TestCert c;
    return c;
}

// --- Local WSS server -------------------------------------------------------------------------

/// Accepts WSS connections on 127.0.0.1 and runs `handler(ws, connection_index)` for each.
/// When the handler returns, the TCP connection is dropped abruptly.
class TestServer {
public:
    using Handler = std::function<asio::awaitable<void>(ServerWs&, int)>;

    TestServer(asio::io_context& io, Handler handler)
        : io_(io),
          acceptor_(io, tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)),
          handler_(std::move(handler)),
          server_tls_(ssl::context::tls_server),
          client_tls_(ssl::context::tls_client) {
        SSL_CTX_use_certificate(server_tls_.native_handle(), test_cert().cert);
        SSL_CTX_use_PrivateKey(server_tls_.native_handle(), test_cert().key);
        client_tls_.set_verify_mode(ssl::verify_peer);
        X509_STORE_add_cert(SSL_CTX_get_cert_store(client_tls_.native_handle()), test_cert().cert);
        asio::co_spawn(io_, accept_loop(), asio::detached);
    }

    WsEndpoint endpoint(std::string target = "/stream") const {
        return {"127.0.0.1", std::to_string(acceptor_.local_endpoint().port()), std::move(target)};
    }
    ssl::context& client_tls() { return client_tls_; }
    void stop() { acceptor_.close(); }
    int connections() const { return next_index_; }

private:
    asio::awaitable<void> accept_loop() {
        for (;;) {
            auto [ec, sock] = co_await acceptor_.async_accept(kAwait);
            if (ec) co_return;
            asio::co_spawn(io_, session(std::move(sock), next_index_++), asio::detached);
        }
    }

    asio::awaitable<void> session(tcp::socket sock, int index) {
        ServerWs ws(std::move(sock), server_tls_);
        auto [hec] = co_await ws.next_layer().async_handshake(ssl::stream_base::server, kAwait);
        if (hec) co_return;
        auto [aec] = co_await ws.async_accept(kAwait);
        if (aec) co_return;
        co_await handler_(ws, index);
        boost::system::error_code ignored;
        beast::get_lowest_layer(ws).socket().close(ignored);
    }

    asio::io_context& io_;
    tcp::acceptor acceptor_;
    Handler handler_;
    ssl::context server_tls_;
    ssl::context client_tls_;
    int next_index_ = 0;
};

asio::awaitable<std::optional<std::string>> read_text(ServerWs& ws) {
    beast::flat_buffer buf;
    auto [ec, n] = co_await ws.async_read(buf, kAwait);
    if (ec) co_return std::nullopt;
    co_return beast::buffers_to_string(buf.data());
}

asio::awaitable<void> write_text(ServerWs& ws, std::string s) {
    ws.text(true);
    co_await ws.async_write(asio::buffer(s), kAwait);
}

asio::awaitable<void> sleep_for(ServerWs& ws, std::chrono::milliseconds d) {
    asio::steady_timer t(ws.get_executor(), d);
    co_await t.async_wait(kAwait);
}

// --- A made-up text protocol, so nothing here depends on a real server's message format --------
//   subscribe:   "SUB <id> a,b"     unsubscribe: "UNSUB <id> a,b"
//   answers:     "OK <id>"  "ERR <id> <text>"  "TOPIC-OK <topic>"  "TOPIC-ERR <topic>"  "NO"
//   "PONG" is ignored; everything else is data.

std::uint64_t id_of(std::string_view msg) {
    const auto pos = msg.find(' ');
    std::uint64_t id = 0;
    if (pos != std::string_view::npos) {
        std::from_chars(msg.data() + pos + 1, msg.data() + msg.size(), id);
    }
    return id;
}

std::string ack(const std::string& request) { return "OK " + std::to_string(id_of(request)); }

WsProtocol test_protocol() {
    WsProtocol p;
    p.encode = [](bool subscribe, const std::vector<std::string>& topics, std::uint64_t id) {
        std::string msg = (subscribe ? "SUB " : "UNSUB ") + std::to_string(id) + " ";
        for (std::size_t i = 0; i < topics.size(); ++i) msg += (i ? "," : "") + topics[i];
        return msg;
    };
    p.classify = [](std::string_view msg, WsAck& ack) {
        const Error refused{ErrorCode::Exchange, "refused", 7};
        if (msg == "PONG") return WsMessageKind::Ignore;
        if (msg.starts_with("OK ")) {
            ack.id = id_of(msg);
        } else if (msg.starts_with("ERR ")) {
            ack.id = id_of(msg);
            ack.result = Error{ErrorCode::Exchange, std::string(msg.substr(msg.rfind(' ') + 1)), 2};
        } else if (msg.starts_with("TOPIC-OK ")) {
            ack.topics = {std::string(msg.substr(9))};
        } else if (msg.starts_with("TOPIC-ERR ")) {
            ack.topics = {std::string(msg.substr(10))};
            ack.result = refused;
        } else if (msg == "NO") {
            ack.result = refused;
        } else {
            return WsMessageKind::Data;
        }
        return WsMessageKind::Ack;
    };
    p.valid_topic = [](std::string_view t) { return t.find(' ') == std::string_view::npos; };
    return p;
}

/// Acks every SUB/UNSUB until the client goes away; records what it received.
asio::awaitable<void> ack_everything(ServerWs& ws, std::vector<std::string>* received = nullptr) {
    while (auto msg = co_await read_text(ws)) {
        if (received) received->push_back(*msg);
        co_await write_text(ws, ack(*msg));
    }
}

WsOptions fast_options() {
    WsOptions o;
    o.connect_timeout = 2s;
    o.backoff_initial = 10ms;
    o.backoff_max = 50ms;
    return o;
}

struct StateLog {
    std::vector<WsState> states;
    std::vector<std::string> reasons;
    WsStateHandler handler() {
        return [this](WsState s, const std::string& r) {
            states.push_back(s);
            reasons.push_back(r);
        };
    }
};

}  // namespace

// --- WsConnection ----------------------------------------------------------------------------

TEST(WsConnection, ForwardsEverythingAndSendsOnlyWhatItIsTold) {
    // Every message reaches on_message; nothing is sent on its own, not even after a reconnect.
    asio::io_context io;
    std::vector<std::vector<std::string>> server_got(2);
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index > 1) co_return;
        auto msg = co_await read_text(ws);
        if (!msg) co_return;
        server_got[index].push_back(*msg);
        co_await write_text(ws, "OK 1");
        co_await write_text(ws, "some data");
        if (index == 0) co_return;  // drop the first connection
        while (auto more = co_await read_text(ws)) server_got[index].push_back(*more);
    });

    std::vector<std::string> messages;
    StateLog log;
    std::shared_ptr<WsConnection> conn;
    int opens = 0;
    conn = WsConnection::create(
        io.get_executor(), server.client_tls(), server.endpoint(), fast_options(),
        [&](std::string_view m) {
            messages.emplace_back(m);
            if (messages.size() == 4) {
                conn->stop();
                server.stop();
            }
        },
        [&](WsState st, const std::string& reason) {
            log.handler()(st, reason);
            if (st == WsState::Open) conn->send("hello #" + std::to_string(++opens));
        });
    conn->send("before start");  // not connected: dropped
    conn->start();
    io.run_for(5s);

    ASSERT_EQ(messages.size(), 4u);
    EXPECT_EQ(messages[0], "OK 1");
    EXPECT_EQ(messages[1], "some data");
    EXPECT_EQ(messages[2], messages[0]);
    EXPECT_EQ(server_got[0], std::vector<std::string>{"hello #1"});
    EXPECT_EQ(server_got[1], std::vector<std::string>{"hello #2"});
    EXPECT_EQ(conn->connections_opened(), 2u);
    EXPECT_EQ(log.states,
              (std::vector{WsState::Open, WsState::Connecting, WsState::Open, WsState::Stopped}));
}

TEST(WsConnection, SilentConnectionIsReplaced) {
    asio::io_context io;
    std::shared_ptr<WsConnection> conn;
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index == 0) {
            co_await sleep_for(ws, 1500ms);  // not reading: no pongs, no data
            co_return;
        }
        co_await write_text(ws, "hello");
        co_await ack_everything(ws);
    });

    StateLog log;
    auto opts = fast_options();
    opts.idle_timeout = 400ms;
    conn = WsConnection::create(
        io.get_executor(), server.client_tls(), server.endpoint("/ws/key"), opts,
        [&](std::string_view) {
            conn->stop();
            server.stop();
        },
        log.handler());
    conn->start();
    io.run_for(5s);

    EXPECT_EQ(conn->connections_opened(), 2u);
    ASSERT_GE(log.states.size(), 2u);
    EXPECT_EQ(log.states[1], WsState::Connecting);
    EXPECT_NE(log.reasons[1].find("idle"), std::string::npos) << log.reasons[1];
}

TEST(WsConnection, MaxLifetimeReconnects) {
    asio::io_context io;
    std::shared_ptr<WsConnection> conn;
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index == 1) {
            conn->stop();
            server.stop();
        }
        co_await ack_everything(ws);
    });

    StateLog log;
    auto opts = fast_options();
    opts.max_lifetime = 200ms;
    opts.backoff_initial = 5s;  // planned reconnects must not wait for the backoff
    conn = WsConnection::create(io.get_executor(), server.client_tls(), server.endpoint(), opts, {},
                                log.handler());
    const auto t0 = std::chrono::steady_clock::now();
    conn->start();
    io.run_for(5s);

    EXPECT_LT(std::chrono::steady_clock::now() - t0, 2s);
    EXPECT_EQ(server.connections(), 2);
    ASSERT_GE(log.reasons.size(), 2u);
    EXPECT_EQ(log.reasons[1], "reconnecting (planned)");
}

TEST(WsConnection, NoLifetimeLimitByDefault) {
    asio::io_context io;
    TestServer server(
        io, [&](ServerWs& ws, int) -> asio::awaitable<void> { co_await ack_everything(ws); });
    auto conn = WsConnection::create(io.get_executor(), server.client_tls(), server.endpoint(),
                                     fast_options(), {}, {});
    conn->start();
    io.run_for(400ms);
    EXPECT_EQ(server.connections(), 1);
    conn->stop();
    server.stop();
    io.run_for(1s);
}

TEST(WsConnection, HeartbeatTextIsSentWhileConnected) {
    asio::io_context io;
    std::vector<std::string> server_got;
    std::shared_ptr<WsConnection> conn;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        while (auto msg = co_await read_text(ws)) {
            server_got.push_back(*msg);
            co_await write_text(ws, "PONG");
        }
    });

    int pongs = 0;
    auto opts = fast_options();
    opts.heartbeat_text = "PING";
    opts.heartbeat_interval = 50ms;
    conn = WsConnection::create(io.get_executor(), server.client_tls(), server.endpoint(), opts,
                                [&](std::string_view m) {
                                    EXPECT_EQ(m, "PONG");
                                    if (++pongs == 3) {
                                        conn->stop();
                                        server.stop();
                                    }
                                },
                                {});
    conn->start();
    io.run_for(5s);

    EXPECT_EQ(pongs, 3);
    ASSERT_GE(server_got.size(), 3u);
    for (const auto& m : server_got) EXPECT_EQ(m, "PING");
}

// --- WsSubscriptions -------------------------------------------------------------------------

TEST(WsSubscriptions, SubscribeDataAndUnsubscribe) {
    asio::io_context io;
    std::vector<std::string> server_got;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        auto sub = co_await read_text(ws);
        if (!sub) co_return;
        server_got.push_back(*sub);
        co_await write_text(ws, ack(*sub));
        co_await write_text(ws, "PONG");  // ignored by the protocol
        co_await write_text(ws, "trade a 1.5");
        co_await ack_everything(ws, &server_got);
    });

    StateLog log;
    std::vector<std::string> messages;
    std::optional<Result<void>> sub_done, unsub_done;
    std::shared_ptr<WsSubscriptions> subs;
    subs = WsSubscriptions::create(
        io.get_executor(), server.client_tls(), server.endpoint(), fast_options(), test_protocol(),
        [&](std::string_view m) {
            messages.emplace_back(m);
            subs->unsubscribe({"a"}, [&](Result<void> r) {
                unsub_done = r;
                subs->stop();
                server.stop();
            });
        },
        log.handler());

    subs->subscribe({"a", "a"},  // duplicate collapses
                    [&](Result<void> r) { sub_done = r; });
    subs->start();
    io.run_for(5s);

    ASSERT_TRUE(sub_done.has_value());
    EXPECT_TRUE(sub_done->ok());
    ASSERT_TRUE(unsub_done.has_value());
    EXPECT_TRUE(unsub_done->ok());
    ASSERT_EQ(messages.size(), 1u);  // acks and ignored messages are not forwarded
    EXPECT_EQ(messages[0], "trade a 1.5");
    ASSERT_EQ(server_got.size(), 2u);
    EXPECT_EQ(server_got[0], "SUB 1 a");
    EXPECT_EQ(server_got[1], "UNSUB 2 a");
    EXPECT_EQ(subs->topic_count(), 0u);
    EXPECT_EQ(log.states, (std::vector{WsState::Open, WsState::Stopped}));
}

TEST(WsSubscriptions, ReconnectRestoresConfirmedSubscriptions) {
    asio::io_context io;
    std::vector<std::string> second_conn_got;
    std::shared_ptr<WsSubscriptions> subs;
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index == 0) {
            auto sub = co_await read_text(ws);
            co_await write_text(ws, ack(*sub));
            subs->subscribe({"b"});  // sent while connected...
            auto sub2 = co_await read_text(ws);
            co_await write_text(ws, ack(*sub2));
            co_return;  // ...then the connection drops
        }
        auto restore = co_await read_text(ws);
        second_conn_got.push_back(*restore);
        co_await write_text(ws, ack(*restore));
        co_await write_text(ws, "data");
        co_await ack_everything(ws);
    });

    StateLog log;
    int messages = 0;
    subs = WsSubscriptions::create(
        io.get_executor(), server.client_tls(), server.endpoint(), fast_options(), test_protocol(),
        [&](std::string_view) {
            ++messages;
            subs->stop();
            server.stop();
        },
        log.handler());
    subs->subscribe({"a"});
    subs->start();
    io.run_for(5s);

    EXPECT_EQ(messages, 1);
    EXPECT_EQ(subs->connections_opened(), 2u);
    ASSERT_EQ(second_conn_got.size(), 1u);
    EXPECT_EQ(second_conn_got[0], "SUB 3 a,b");
    EXPECT_EQ(log.states,
              (std::vector{WsState::Open, WsState::Connecting, WsState::Open, WsState::Stopped}));
}

TEST(WsSubscriptions, UnansweredSubscribeIsRetriedAfterReconnect) {
    asio::io_context io;
    std::vector<std::string> second_conn_got;
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index == 0) {
            co_await read_text(ws);  // take the subscribe, then drop the connection
            co_return;
        }
        co_await ack_everything(ws, &second_conn_got);
    });

    std::optional<Result<void>> done;
    std::shared_ptr<WsSubscriptions> subs =
        WsSubscriptions::create(io.get_executor(), server.client_tls(), server.endpoint(),
                                fast_options(), test_protocol(), {}, {});
    subs->subscribe({"a"}, [&](Result<void> r) {
        done = r;
        subs->stop();
        server.stop();
    });
    subs->start();
    io.run_for(5s);

    ASSERT_TRUE(done.has_value());
    EXPECT_TRUE(done->ok());
    EXPECT_EQ(second_conn_got, std::vector<std::string>{"SUB 2 a"});
    EXPECT_EQ(subs->topic_count(), 1u);
}

TEST(WsSubscriptions, RejectedSubscriptionIsReportedAndForgotten) {
    asio::io_context io;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        auto sub = co_await read_text(ws);
        co_await write_text(ws, "ERR " + std::to_string(id_of(*sub)) + " unknown-topic");
        co_await ack_everything(ws);
    });

    std::optional<Result<void>> done;
    std::shared_ptr<WsSubscriptions> subs =
        WsSubscriptions::create(io.get_executor(), server.client_tls(), server.endpoint(),
                                fast_options(), test_protocol(), {}, {});
    subs->subscribe({"nope"}, [&](Result<void> r) {
        done = r;
        subs->stop();
        server.stop();
    });
    subs->start();
    io.run_for(5s);

    ASSERT_TRUE(done.has_value());
    ASSERT_FALSE(done->ok());
    EXPECT_EQ(done->error().code, ErrorCode::Exchange);
    EXPECT_EQ(done->error().exchange_code, 2);
    EXPECT_EQ(done->error().message, "unknown-topic");
    EXPECT_EQ(subs->topic_count(), 0u);
}

TEST(WsSubscriptions, LocalValidation) {
    asio::io_context io;
    auto protocol = test_protocol();
    protocol.max_topics = 2;
    ssl::context tls(ssl::context::tls_client);
    auto subs = WsSubscriptions::create(io.get_executor(), tls, {"localhost", "1", "/"},
                                        fast_options(), protocol, {}, {});

    std::vector<Result<void>> results;
    auto collect = [&](Result<void> r) { results.push_back(std::move(r)); };
    subs->subscribe({"bad name"}, collect);
    subs->subscribe({"a", "b", "c"}, collect);
    subs->stop();
    subs->subscribe({"a"}, collect);
    io.run_for(1s);

    ASSERT_EQ(results.size(), 3u);
    EXPECT_EQ(results[0].error().code, ErrorCode::InvalidArgument);
    EXPECT_EQ(results[1].error().code, ErrorCode::InvalidArgument);
    EXPECT_EQ(results[2].error().code, ErrorCode::Cancelled);
}

TEST(WsSubscriptions, LongListsAreSplitAndDoneFiresOnce) {
    asio::io_context io;
    std::vector<std::string> server_got;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        co_await ack_everything(ws, &server_got);
    });

    auto protocol = test_protocol();
    protocol.max_topics_per_message = 2;
    int done_calls = 0;
    std::optional<Result<void>> done;
    std::shared_ptr<WsSubscriptions> subs =
        WsSubscriptions::create(io.get_executor(), server.client_tls(), server.endpoint(),
                                fast_options(), protocol, {}, {});
    subs->subscribe({"a", "b", "c", "d", "e"}, [&](Result<void> r) {
        ++done_calls;
        done = r;
        subs->stop();
        server.stop();
    });
    subs->start();
    io.run_for(5s);

    EXPECT_EQ(done_calls, 1);
    ASSERT_TRUE(done.has_value());
    EXPECT_TRUE(done->ok());
    EXPECT_EQ(server_got, (std::vector<std::string>{"SUB 1 a,b", "SUB 2 c,d", "SUB 3 e"}));
    EXPECT_EQ(subs->topic_count(), 5u);
}

TEST(WsSubscriptions, AnswersMatchedByTopic) {
    // A server that answers per topic, without echoing an id. One topic is refused.
    asio::io_context io;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        co_await read_text(ws);
        co_await write_text(ws, "TOPIC-OK a");
        co_await write_text(ws, "TOPIC-ERR b");
        co_await write_text(ws, "TOPIC-OK c");
        co_await ack_everything(ws);
    });

    std::optional<Result<void>> done;
    std::shared_ptr<WsSubscriptions> subs =
        WsSubscriptions::create(io.get_executor(), server.client_tls(), server.endpoint(),
                                fast_options(), test_protocol(), {}, {});
    subs->subscribe({"a", "b", "c"}, [&](Result<void> r) {
        done = r;
        subs->stop();
        server.stop();
    });
    subs->start();
    io.run_for(5s);

    ASSERT_TRUE(done.has_value());  // only after all three were answered
    ASSERT_FALSE(done->ok());
    EXPECT_EQ(done->error().exchange_code, 7);
    EXPECT_EQ(subs->topic_count(), 2u);  // a and c stay, b is forgotten
}

TEST(WsSubscriptions, AnswerWithoutIdOrTopicSettlesTheOldestRequest) {
    asio::io_context io;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        co_await read_text(ws);
        co_await read_text(ws);
        co_await write_text(ws, "NO");
        co_await write_text(ws, "OK 2");
        co_await ack_everything(ws);
    });

    std::optional<Result<void>> first, second;
    std::shared_ptr<WsSubscriptions> subs =
        WsSubscriptions::create(io.get_executor(), server.client_tls(), server.endpoint(),
                                fast_options(), test_protocol(), {}, {});
    subs->subscribe({"a"}, [&](Result<void> r) { first = r; });
    subs->subscribe({"b"}, [&](Result<void> r) {
        second = r;
        subs->stop();
        server.stop();
    });
    subs->start();
    io.run_for(5s);

    ASSERT_TRUE(first.has_value());
    EXPECT_FALSE(first->ok());
    ASSERT_TRUE(second.has_value());
    EXPECT_TRUE(second->ok());
    EXPECT_EQ(subs->topic_count(), 1u);
}

TEST(WsSubscriptions, ServerThatNeverAnswers) {
    // expects_acks = false: sent counts as confirmed, and is restored after a reconnect.
    asio::io_context io;
    std::vector<std::vector<std::string>> server_got(2);
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index > 1) co_return;
        auto msg = co_await read_text(ws);
        if (!msg) co_return;
        server_got[index].push_back(*msg);
        if (index == 0) co_return;  // drop the first connection
        co_await write_text(ws, "data");
        while (co_await read_text(ws)) {
        }
    });

    auto protocol = test_protocol();
    protocol.expects_acks = false;
    StateLog log;
    std::optional<Result<void>> done;
    std::shared_ptr<WsSubscriptions> subs;
    subs = WsSubscriptions::create(
        io.get_executor(), server.client_tls(), server.endpoint(), fast_options(), protocol,
        [&](std::string_view) {
            subs->stop();
            server.stop();
        },
        log.handler());
    subs->subscribe({"a"}, [&](Result<void> r) { done = r; });
    subs->start();
    io.run_for(5s);

    ASSERT_TRUE(done.has_value());
    EXPECT_TRUE(done->ok());
    EXPECT_EQ(server_got[0], std::vector<std::string>{"SUB 1 a"});
    EXPECT_EQ(server_got[1], std::vector<std::string>{"SUB 2 a"});
    EXPECT_EQ(log.states,
              (std::vector{WsState::Open, WsState::Connecting, WsState::Open, WsState::Stopped}));
}

// --- WsRpc -----------------------------------------------------------------------------------
// Made-up protocol: request "REQ <id> <text>", answer "RES <id> <text>".

namespace {

WsRpc::Encoder say(std::string text) {
    return [text = std::move(text)](std::uint64_t id) {
        return "REQ " + std::to_string(id) + " " + text;
    };
}

std::optional<std::uint64_t> read_id(std::string_view msg) {
    if (!msg.starts_with("RES ")) return std::nullopt;
    return id_of(msg);
}

std::string answer(const std::string& request, const std::string& text) {
    return "RES " + std::to_string(id_of(request)) + " " + text;
}

}  // namespace

TEST(WsRpc, ResponsesAreRoutedById) {
    asio::io_context io;
    std::vector<std::string> requests;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        auto a = co_await read_text(ws);
        auto b = co_await read_text(ws);
        requests = {*a, *b};
        // Answer out of order, with something that is not an answer in between.
        co_await write_text(ws, answer(*b, "for b"));
        co_await write_text(ws, "NEWS nobody asked for");
        co_await write_text(ws, answer(*a, "for a"));
        while (co_await read_text(ws)) {
        }
    });

    std::optional<Result<std::string>> ra, rb;
    std::shared_ptr<WsRpc> rpc;
    auto finish = [&] {
        if (ra && rb) {
            rpc->stop();
            server.stop();
        }
    };
    rpc = WsRpc::create(io.get_executor(), server.client_tls(), server.endpoint("/rpc"),
                        fast_options(), 2s, read_id, [&](WsState s, const std::string&) {
                            if (s != WsState::Open) return;
                            rpc->request(say("first"), [&](Result<std::string> r) {
                                ra = r;
                                finish();
                            });
                            rpc->request(say("second"), [&](Result<std::string> r) {
                                rb = r;
                                finish();
                            });
                        });
    rpc->start();
    io.run_for(5s);

    EXPECT_EQ(requests, (std::vector<std::string>{"REQ 1 first", "REQ 2 second"}));
    ASSERT_TRUE(ra && ra->ok());
    EXPECT_EQ(**ra, "RES 1 for a");
    ASSERT_TRUE(rb && rb->ok());
    EXPECT_EQ(**rb, "RES 2 for b");
}

TEST(WsRpc, NotConnectedIsNetworkError) {
    asio::io_context io;
    ssl::context tls(ssl::context::tls_client);
    auto rpc = WsRpc::create(io.get_executor(), tls, {"localhost", "1", "/"}, fast_options(), 1s,
                             read_id, {});
    std::optional<Result<std::string>> r;
    rpc->request(say("x"), [&](Result<std::string> x) { r = x; });
    io.run_for(1s);
    ASSERT_TRUE(r.has_value());
    EXPECT_EQ(r->error().code, ErrorCode::Network);
}

TEST(WsRpc, NoAnswerIsTimeout) {
    asio::io_context io;
    TestServer server(io, [&](ServerWs& ws, int) -> asio::awaitable<void> {
        while (co_await read_text(ws)) {
        }  // read, never answer
    });
    std::optional<Result<std::string>> r;
    std::shared_ptr<WsRpc> rpc;
    rpc = WsRpc::create(io.get_executor(), server.client_tls(), server.endpoint("/"),
                        fast_options(), 200ms, read_id, [&](WsState s, const std::string&) {
                            if (s != WsState::Open) return;
                            rpc->request(say("x"), [&](Result<std::string> x) {
                                r = x;
                                rpc->stop();
                                server.stop();
                            });
                        });
    rpc->start();
    io.run_for(5s);
    ASSERT_TRUE(r.has_value());
    ASSERT_FALSE(r->ok());
    EXPECT_EQ(r->error().code, ErrorCode::Timeout);
}

TEST(WsRpc, ConnectionLostWithRequestInFlightIsTimeout) {
    asio::io_context io;
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index == 0) {
            co_await read_text(ws);  // take the request, then drop the connection
            co_return;
        }
        while (co_await read_text(ws)) {
        }
    });
    StateLog log;
    std::optional<Result<std::string>> r;
    std::shared_ptr<WsRpc> rpc;
    rpc = WsRpc::create(io.get_executor(), server.client_tls(), server.endpoint("/"),
                        fast_options(), 5s, read_id, [&](WsState s, const std::string& why) {
                            log.handler()(s, why);
                            if (s == WsState::Open && !r) {
                                rpc->request(say("x"), [&](Result<std::string> x) { r = x; });
                            }
                            if (s == WsState::Open && r) {  // reconnected
                                rpc->stop();
                                server.stop();
                            }
                        });
    rpc->start();
    io.run_for(5s);
    ASSERT_TRUE(r.has_value());
    ASSERT_FALSE(r->ok());
    EXPECT_EQ(r->error().code, ErrorCode::Timeout);
    EXPECT_NE(r->error().message.find("connection lost"), std::string::npos);
    EXPECT_EQ(log.states,
              (std::vector{WsState::Open, WsState::Connecting, WsState::Open, WsState::Stopped}));
}

TEST(WsRpc, RotationKeepsServingInFlightRequests) {
    asio::io_context io;
    bool old_session_closed_gracefully = false;
    int conn_of_b = -1;
    TestServer server(io, [&](ServerWs& ws, int index) -> asio::awaitable<void> {
        if (index == 0) {
            auto a = co_await read_text(ws);
            co_await sleep_for(ws, 600ms);  // the rotation happens meanwhile
            co_await write_text(ws, answer(*a, "a"));
            beast::flat_buffer buf;
            auto [ec, n] = co_await ws.async_read(buf, kAwait);
            old_session_closed_gracefully = ec == websocket::error::closed;
            co_return;
        }
        // Later sessions (the rotation repeats every 300 ms) may get nothing before closing.
        auto b = co_await read_text(ws);
        if (!b) co_return;
        conn_of_b = index;
        co_await write_text(ws, answer(*b, "b"));
        while (co_await read_text(ws)) {
        }
    });

    auto opts = fast_options();
    opts.max_lifetime = 300ms;
    std::optional<Result<std::string>> ra, rb;
    std::shared_ptr<WsRpc> rpc;
    asio::steady_timer later(io);
    rpc = WsRpc::create(io.get_executor(), server.client_tls(), server.endpoint("/"), opts, 3s,
                        read_id, [&](WsState s, const std::string&) {
                            if (s != WsState::Open || ra) return;
                            rpc->request(say("a"), [&](Result<std::string> x) { ra = x; });
                        });
    later.expires_after(450ms);  // after the rotation, before "a" is answered
    later.async_wait([&](auto) { rpc->request(say("b"), [&](Result<std::string> x) { rb = x; }); });
    asio::steady_timer done(io, 1500ms);
    done.async_wait([&](auto) {
        rpc->stop();
        server.stop();
    });
    rpc->start();
    io.run_for(5s);

    ASSERT_TRUE(ra && ra->ok()) << (ra ? ra->error().message : "no result");
    EXPECT_NE((*ra)->find(" a"), std::string::npos);
    ASSERT_TRUE(rb && rb->ok()) << (rb ? rb->error().message : "no result");
    EXPECT_EQ(conn_of_b, 1);
    EXPECT_TRUE(old_session_closed_gracefully);
}

// --- Live (network) --------------------------------------------------------------------------
// Run with BINANCE_LIVE_TESTS=1. Public data only, no API key. These go through the Binance
// message formats that client.cpp plugs into the transport.

namespace binance::detail {
net::WsProtocol stream_protocol(Market market);
std::string ws_api_message(std::uint64_t id, std::string_view method, std::string_view params_json);
std::optional<std::uint64_t> ws_api_id(std::string_view msg);
}  // namespace binance::detail

class LiveWs : public ::testing::Test {
protected:
    void SetUp() override {
        if (!std::getenv("BINANCE_LIVE_TESTS")) GTEST_SKIP() << "set BINANCE_LIVE_TESTS=1";
    }
};

TEST_F(LiveWs, FuturesAndSpotBookTickerStreams) {
    using binance::Market;
    asio::io_context io;
    auto tls = make_tls_context();
    std::string futures_msg, spot_msg;
    std::shared_ptr<WsSubscriptions> futures, spot;
    auto maybe_stop = [&] {
        if (!futures_msg.empty() && !spot_msg.empty()) {
            futures->stop();
            spot->stop();
        }
    };
    futures =
        WsSubscriptions::create(io.get_executor(), tls, {"fstream.binance.com", "443", "/stream"},
                                {}, binance::detail::stream_protocol(Market::Futures),
                                [&](std::string_view m) {
                                    if (futures_msg.empty()) futures_msg = m;
                                    maybe_stop();
                                },
                                {});
    spot = WsSubscriptions::create(io.get_executor(), tls, {"stream.binance.com", "443", "/stream"},
                                   {}, binance::detail::stream_protocol(Market::Spot),
                                   [&](std::string_view m) {
                                       if (spot_msg.empty()) spot_msg = m;
                                       maybe_stop();
                                   },
                                   {});
    std::optional<Result<void>> fdone, sdone;
    futures->subscribe({"btcusdt@bookTicker"}, [&](Result<void> r) { fdone = r; });
    spot->subscribe({"btcusdt@bookTicker"}, [&](Result<void> r) { sdone = r; });
    futures->start();
    spot->start();
    io.run_for(15s);

    ASSERT_TRUE(fdone && fdone->ok());
    ASSERT_TRUE(sdone && sdone->ok());
    EXPECT_NE(futures_msg.find(R"("stream":"btcusdt@bookTicker")"), std::string::npos)
        << futures_msg;
    EXPECT_NE(spot_msg.find(R"("stream":"btcusdt@bookTicker")"), std::string::npos) << spot_msg;
}

TEST_F(LiveWs, FuturesWebSocketApiTickerPrice) {
    asio::io_context io;
    auto tls = make_tls_context();
    std::optional<Result<std::string>> r;
    std::shared_ptr<WsRpc> rpc;
    rpc = WsRpc::create(io.get_executor(), tls, {"ws-fapi.binance.com", "443", "/ws-fapi/v1"}, {},
                        10s, binance::detail::ws_api_id, [&](WsState s, const std::string& why) {
                            if (s == WsState::Connecting)
                                std::cerr << "connecting: " << why << "\n";
                            if (s != WsState::Open) return;
                            rpc->request(
                                [](std::uint64_t id) {
                                    return binance::detail::ws_api_message(
                                        id, "ticker.price", R"({"symbol":"BTCUSDT"})");
                                },
                                [&](Result<std::string> x) {
                                    r = x;
                                    rpc->stop();
                                });
                        });
    rpc->start();
    io.run_for(15s);

    ASSERT_TRUE(r.has_value());
    ASSERT_TRUE(r->ok()) << r->error().message;
    EXPECT_NE((*r)->find(R"("status":200)"), std::string::npos) << **r;
    EXPECT_NE((*r)->find("\"price\""), std::string::npos) << **r;
}
