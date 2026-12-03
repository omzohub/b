#pragma once
#include <windows.h>
#include <string>
#include <vector>

namespace hollow {
bool hollow_into(const std::string& target, const std::vector<uint8_t>& payload);
std::vector<uint8_t> load_self();
} // namespace hollow