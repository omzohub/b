// util/hollow.hpp
#pragma once
#include <windows.h>
#include <vector>
#include <string>

namespace hollow {

std::vector<uint8_t> load_self();
bool hollow_into(const std::string& target,
                 const std::vector<uint8_t>& payload);

} // namespace hollow