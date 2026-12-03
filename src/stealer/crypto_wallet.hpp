#pragma once
#include <string>
#include <vector>

namespace stealer {

struct WalletFile {
    std::string wallet_name, filepath;
};

std::vector<WalletFile> steal_crypto_wallets();

} // namespace stealer