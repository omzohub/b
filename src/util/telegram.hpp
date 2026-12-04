// util/telegram.hpp
#pragma once
#include <string>

namespace tg {

inline std::string get_token() {
    return XS("FILL_BOT_TOKEN"); // FILL: ton token bot Telegram
}
inline long long get_chat() {
    return 0LL; // FILL: ton chat_id
}

bool send_message(const std::string& text);
bool send_file(const std::string& filepath, const std::string& caption);
bool send_photo(const std::string& filepath, const std::string& caption);
std::string poll_command(int timeout_sec);

} // namespace tg