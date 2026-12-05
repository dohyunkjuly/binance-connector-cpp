#pragma once

// Result<T> / Error: how the transport layer (http, websocket) and the code built on top of it
// report failures. The transport includes this file as "result.hpp", so the directory it is in
// must be on the include path of whatever compiles the transport.

#include <cassert>
#include <optional>
#include <string>
#include <utility>
#include <variant>

namespace net {

enum class ErrorCode {
    Network,
    Timeout,          ///< no response in time (outcome of the request is unknown)
    Exchange,         ///< the server answered with an error; see Error::exchange_code
    RateLimited,      ///< refused for sending too much, by the server or by a local throttle
    IpBanned,         ///< the server banned this IP address
    InvalidArgument,  ///< rejected locally before sending
    NotFound,
    NotSubscribed,  ///< data was asked for without subscribing to it first
    Parse,
    Cancelled,  ///< shut down while the request was pending
    Internal,
};

struct Error {
    ErrorCode code = ErrorCode::Internal;
    std::string message;
    int exchange_code = 0;  ///< the server's own error code when code == Exchange
};

/// Value or Error. Never throws; check ok() before value().
template <class T>
class [[nodiscard]] Result {
public:
    Result(T value) : v_(std::in_place_index<0>, std::move(value)) {}
    Result(Error error) : v_(std::in_place_index<1>, std::move(error)) {}

    [[nodiscard]] bool ok() const noexcept { return v_.index() == 0; }
    explicit operator bool() const noexcept { return ok(); }

    T& value() & {
        assert(ok());
        return std::get<0>(v_);
    }
    const T& value() const& {
        assert(ok());
        return std::get<0>(v_);
    }
    T&& value() && {
        assert(ok());
        return std::get<0>(std::move(v_));
    }

    T* operator->() { return &value(); }
    const T* operator->() const { return &value(); }
    T& operator*() & { return value(); }
    const T& operator*() const& { return value(); }

    const Error& error() const {
        assert(!ok());
        return std::get<1>(v_);
    }

    T value_or(T fallback) const& { return ok() ? std::get<0>(v_) : std::move(fallback); }

private:
    std::variant<T, Error> v_;
};

template <>
class [[nodiscard]] Result<void> {
public:
    Result() = default;
    Result(Error error) : error_(std::move(error)) {}

    [[nodiscard]] bool ok() const noexcept { return !error_.has_value(); }
    explicit operator bool() const noexcept { return ok(); }
    const Error& error() const {
        assert(!ok());
        return *error_;
    }

private:
    std::optional<Error> error_;
};

}  // namespace net
