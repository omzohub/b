// stealer/system_info.hpp
#pragma once
#include <string>

namespace stealer {

struct SystemInfo {
    std::string hostname;
    std::string username;
    std::string os_version;
    std::string cpu;
    std::string gpu;
    std::string ram_total;
    std::string ip_public;
    std::string ip_local;
    std::string country;
    std::string mac_address;
    std::string hwid;
};

SystemInfo   collect_system_info();
std::string  format_system_info(const SystemInfo& info);

} // namespace stealer