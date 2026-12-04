// rat/commands.hpp
#pragma once
#include <string>

namespace rat {

struct CommandResult {
    bool        success;
    std::string output;
    std::string file_to_send;
};

CommandResult dispatch(const std::string& cmd);

} // namespace rat