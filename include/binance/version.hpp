#pragma once

#include <string_view>

namespace binance {

/// Library version string, e.g. "0.2.0".
std::string_view version() noexcept;

}  // namespace binance
