// util/persist.hpp
#pragma once
#include <string>

namespace persist {

bool add_registry_run(const std::string& name, const std::string& exe_path);
bool install_to_appdata(const std::string& name);
bool add_scheduled_task(const std::string& task_name, const std::string& exe_path);
bool is_installed(const std::string& name);
bool hash_matches(const std::string& name);
bool update(const std::string& name);

} // namespace persist