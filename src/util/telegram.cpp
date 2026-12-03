#include "telegram.hpp"
#include "xstr.hpp"
#include <curl/curl.h>
#include <nlohmann/json.hpp>
#include <fstream>
#include <sstream>
#include <filesystem>

using json = nlohmann::json;
namespace fs = std::filesystem;

namespace tg {

static long long last_update_id = 0;

static const std::string BASE() {
    return XS("https://api.telegram.org/bot") + get_token();
}

static size_t write_cb(char* ptr, size_t size, size_t nmemb, std::string* s) {
    s->append(ptr, size * nmemb);
    return size * nmemb;
}

static std::string post_json(const std::string& endpoint, const std::string& body) {
    CURL* curl = curl_easy_init();
    if (!curl) return "";
    std::string resp;
    std::string url = BASE() + endpoint;
    struct curl_slist* headers = nullptr;
    headers = curl_slist_append(headers, XS("Content-Type: application/json").c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_perform(curl);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return resp;
}

bool send_message(const std::string& text) {
    json j;
    j[XS("chat_id")]    = get_chat();
    j[XS("text")]       = text;
    j[XS("parse_mode")] = XS("HTML");
    std::string r = post_json(XS("/sendMessage"), j.dump());
    if (r.empty()) return false;
    return json::parse(r, nullptr, false).value(XS("ok"), false);
}

bool send_file(const std::string& filepath, const std::string& caption) {
    if (!fs::exists(filepath)) return false;
    CURL* curl = curl_easy_init();
    if (!curl) return false;
    std::string resp;
    std::string url = BASE() + XS("/sendDocument");
    curl_mime* mime = curl_mime_init(curl);
    curl_mimepart* part;

    part = curl_mime_addpart(mime);
    curl_mime_name(part, XS("chat_id").c_str());
    curl_mime_data(part, std::to_string(get_chat()).c_str(), CURL_ZERO_TERMINATED);

    part = curl_mime_addpart(mime);
    curl_mime_name(part, XS("document").c_str());
    curl_mime_filedata(part, filepath.c_str());

    if (!caption.empty()) {
        part = curl_mime_addpart(mime);
        curl_mime_name(part, XS("caption").c_str());
        curl_mime_data(part, caption.c_str(), CURL_ZERO_TERMINATED);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 60L);
    curl_easy_perform(curl);
    curl_mime_free(mime);
    curl_easy_cleanup(curl);
    if (resp.empty()) return false;
    return json::parse(resp, nullptr, false).value(XS("ok"), false);
}

bool send_photo(const std::string& filepath, const std::string& caption) {
    if (!fs::exists(filepath)) return false;
    CURL* curl = curl_easy_init();
    if (!curl) return false;
    std::string resp;
    std::string url = BASE() + XS("/sendPhoto");
    curl_mime* mime = curl_mime_init(curl);
    curl_mimepart* part;

    part = curl_mime_addpart(mime);
    curl_mime_name(part, XS("chat_id").c_str());
    curl_mime_data(part, std::to_string(get_chat()).c_str(), CURL_ZERO_TERMINATED);

    part = curl_mime_addpart(mime);
    curl_mime_name(part, XS("photo").c_str());
    curl_mime_filedata(part, filepath.c_str());

    if (!caption.empty()) {
        part = curl_mime_addpart(mime);
        curl_mime_name(part, XS("caption").c_str());
        curl_mime_data(part, caption.c_str(), CURL_ZERO_TERMINATED);
    }

    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_cb);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &resp);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_perform(curl);
    curl_mime_free(mime);
    curl_easy_cleanup(curl);
    if (resp.empty()) return false;
    return json::parse(resp, nullptr, false).value(XS("ok"), false);
}

std::string poll_command(int timeout_sec) {
    json j;
    j[XS("timeout")]         = timeout_sec;
    j[XS("allowed_updates")] = json::array({XS("message")});
    if (last_update_id > 0) j[XS("offset")] = last_update_id + 1;

    std::string r = post_json(XS("/getUpdates"), j.dump());
    if (r.empty()) return "";
    auto parsed = json::parse(r, nullptr, false);
    if (parsed.is_discarded() || !parsed.value(XS("ok"), false)) return "";
    auto& results = parsed[XS("result")];
    if (results.empty()) return "";

    auto& upd = results.back();
    last_update_id = upd[XS("update_id")].get<long long>();
    if (!upd.contains(XS("message"))) return "";
    auto& msg = upd[XS("message")];
    if (!msg.contains(XS("text"))) return "";
    long long from = msg[XS("chat")][XS("id")].get<long long>();
    if (from != get_chat()) return "";
    return msg[XS("text")].get<std::string>();
}

} // namespace tg