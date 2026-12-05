#pragma once
#include "licensekit.h"
#include <string_view>
namespace licensekit {
// JSON must be built using trusted application policy and a JSON serializer.
inline int check(std::string_view request) noexcept {
    if (lk_abi_version() != 1) return LK_INTERNAL;
    return lk_verify_json(reinterpret_cast<const uint8_t*>(request.data()), request.size());
}
inline bool allowed(std::string_view request) noexcept { return check(request) == LK_VALID; }
}
