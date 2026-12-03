#pragma once
#include <string>

namespace stealer {

struct SystemInfo {
    std::string hostname, username, os_version, cpu, gpu;
    std::string ram_total, ip_public, ip_local, country, hwid, mac_address;
};

SystemInfo collect_system_info();
std::string format_system_info(const SystemInfo& info);

} // namespace stealer