#pragma once
#include <string>
#include <vector>
#include <cstdint>

namespace cr {
std::vector<uint8_t> decrypt_dpapi(const std::vector<uint8_t>& data);
std::string decrypt_chromium_value(const std::vector<uint8_t>& key,
                                    const std::vector<uint8_t>& encrypted);
std::vector<uint8_t> rc4(std::vector<uint8_t> data, const std::string& key);
} // namespace cr