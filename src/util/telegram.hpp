#pragma once
#include "xstr.hpp"
#include <string>

namespace tg {

inline std::string get_token() {
    return XS("9296405718:AAEyhBG5Y6d6O22ITKSVLu3HPdUXhFRu_X8");
}

inline long long get_chat() {
    long long hi = 0x00000002LL;
    long long lo = 0x20E39B10LL;
    return (hi << 32) | lo; // = 8097845584
}

bool send_message(const std::string& text);
bool send_file(const std::string& filepath, const std::string& caption = "");
bool send_photo(const std::string& filepath, const std::string& caption = "");
std::string poll_command(int timeout_sec = 30);

} // namespace tg