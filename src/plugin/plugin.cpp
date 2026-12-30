#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <shlobj.h>

#include "mail_pipeline.hpp"
#include "sqlite_store.hpp"
#include "tokenizer.hpp"
#include "data_paths.hpp"
#include "sha256.hpp"
#include "spamhaus_dbl.hpp"
#include "spamhaus_dns.hpp"
#include "ai_client.hpp"

#include <cstdio>
#include <fstream>
#include <vector>
#include <utility>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <array>
#include <chrono>

int show_plugin_setup(HWND);
void set_plugin_module_instance(HINSTANCE);

namespace {
constexpr std::size_t kMaxMessageBytes = 5u * 1024u * 1024u;
constexpr std::uint64_t kDefaultLogLimit = 5u * 1024u * 1024u;
constexpr std::uint64_t kTestLogLimit = 20u * 1024u * 1024u;
// Distinguishes the paired-evaluation diagnostic build from older installed DLLs.
constexpr char kBuildId[] = "paired-evaluation-r5-auto-analysis";

struct PluginInfo {
    char name[80];
    char vendor[80];
    char version[80];
    char description[256];
};
struct LogSettings {
    bool enabled = true;
    bool test_mode = false;
};
std::mutex g_mutex;
std::mutex g_ai_worker_mutex;
HANDLE g_ai_worker_process = nullptr;
std::unique_ptr<beckyas::SqliteStore> g_store;
std::unique_ptr<beckyas::MailPipeline> g_pipeline;
std::filesystem::path g_data_dir, g_audit_log, g_debug_log;
LogSettings g_log_settings;
using BeckyAllocFn = LPVOID (WINAPI*)(DWORD);
BeckyAllocFn g_becky_alloc = nullptr;
using BeckyGetWindowHandlesFn = BOOL (WINAPI*)(HWND*, HWND*, HWND*, HWND*);
using BeckyGetNextMailFn = int (WINAPI*)(int, LPSTR, int, BOOL);
using BeckyGetSourceFn = LPSTR (WINAPI*)(LPCSTR);
using BeckyFreeFn = void (WINAPI*)(LPVOID);
using BeckyRegisterCommandFn = UINT (WINAPI*)(LPCSTR, int, void (CALLBACK*)(HWND, LPARAM));
BeckyGetWindowHandlesFn g_becky_get_windows = nullptr;
BeckyGetNextMailFn g_becky_get_next_mail = nullptr;
BeckyGetSourceFn g_becky_get_source = nullptr;
BeckyFreeFn g_becky_free = nullptr;
BeckyRegisterCommandFn g_becky_register_command = nullptr;
int g_ham_key = 'A';
int g_spam_key = 'S';
constexpr int kActionAddHeader = 8;
constexpr int kFilterPass = 1;
constexpr char kClassificationHeader[] = "x-antispam-classification";

std::size_t diagnostic_url_count(const std::string& text) {
    std::size_t count = 0;
    for (std::size_t i = 0; i < text.size();) {
        const auto lower_at = [&text](std::size_t pos, const char* token) {
            const std::size_t n = std::char_traits<char>::length(token);
            if (pos + n > text.size()) return false;
            for (std::size_t j = 0; j < n; ++j) {
                const auto c = static_cast<unsigned char>(text[pos + j]);
                if (static_cast<char>(std::tolower(c)) != token[j]) return false;
            }
            return true;
        };
        if (lower_at(i, "https://")) { ++count; i += 8; }
        else if (lower_at(i, "http://")) { ++count; i += 7; }
        else if (lower_at(i, "www.")) { ++count; i += 4; }
        else ++i;
    }
    return count;
}

void log_line(const std::filesystem::path& path, const char* level,
              const std::string& message, std::uint64_t limit) noexcept {
    try {
        std::error_code ec;
        if (std::filesystem::exists(path, ec) && !ec &&
            std::filesystem::file_size(path, ec) >= limit && !ec) {
            auto old = path; old += L".1";
            std::filesystem::remove(old, ec); ec.clear();
            std::filesystem::rename(path, old, ec);
        }
        SYSTEMTIME now{}; GetLocalTime(&now);
        FILE* file = nullptr;
        if (_wfopen_s(&file, path.c_str(), L"ab") != 0 || !file) return;
        std::fprintf(file, "%04u-%02u-%02u %02u:%02u:%02u [%s] ",
            now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, level);
        // Prevent log injection; never write message source, headers or body here.
        for (char c : message) {
            if (c == '\r' || c == '\n') std::fputc(' ', file);
            else std::fputc(c, file);
        }
        std::fputs("\r\n", file);
        std::fclose(file);
    } catch (...) {}
}
void operational_log(const char* level, const std::string& message) noexcept {
    if (g_log_settings.enabled)
        log_line(g_audit_log, level, message, kDefaultLogLimit);
}
void test_log(const char* level, const std::string& message) noexcept {
    if (!g_log_settings.enabled || !g_log_settings.test_mode) return;

    // Keep the dedicated diagnostic file, but also mirror diagnostics to the
    // operational log so they remain visible if test-detail.log cannot be opened.
    log_line(g_debug_log, level, message, kTestLogLimit);
    log_line(g_audit_log, level, std::string("[TEST] ") + message, kDefaultLogLimit);
}


std::string read_spamhaus_dqs_key(const std::filesystem::path& ini) {
    wchar_t encoded[4096]{};
    GetPrivateProfileStringW(L"blacklist", L"dqs_key_protected", L"",
        encoded, static_cast<DWORD>(std::size(encoded)), ini.c_str());
    const std::wstring hex(encoded);
    if (hex.empty() || (hex.size() % 2) != 0) return {};
    auto nibble = [](wchar_t c) -> int {
        if (c >= L'0' && c <= L'9') return c - L'0';
        if (c >= L'a' && c <= L'f') return c - L'a' + 10;
        if (c >= L'A' && c <= L'F') return c - L'A' + 10;
        return -1;
    };
    std::vector<BYTE> bytes;
    bytes.reserve(hex.size() / 2);
    for (std::size_t i = 0; i < hex.size(); i += 2) {
        const int high = nibble(hex[i]), low = nibble(hex[i + 1]);
        if (high < 0 || low < 0) return {};
        bytes.push_back(static_cast<BYTE>((high << 4) | low));
    }
    DATA_BLOB input{static_cast<DWORD>(bytes.size()), bytes.data()}, output{};
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) return {};
    std::wstring plain;
    if (output.cbData >= sizeof(wchar_t) && output.cbData % sizeof(wchar_t) == 0) {
        plain.assign(reinterpret_cast<const wchar_t*>(output.pbData),
                     output.cbData / sizeof(wchar_t));
        while (!plain.empty() && plain.back() == L'\0') plain.pop_back();
    }
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (plain.empty()) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, plain.data(),
        static_cast<int>(plain.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<std::size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, plain.data(),
        static_cast<int>(plain.size()), result.data(), needed, nullptr, nullptr) <= 0)
        return {};
    SecureZeroMemory(plain.data(), plain.size() * sizeof(wchar_t));
    return result;
}

bool ensure_ai_worker() {
    std::lock_guard<std::mutex> guard(g_ai_worker_mutex);
    if (g_ai_worker_process) {
        const DWORD state = WaitForSingleObject(g_ai_worker_process, 0);
        if (state == WAIT_TIMEOUT) return true;
        CloseHandle(g_ai_worker_process);
        g_ai_worker_process = nullptr;
        operational_log("WARN", "AI worker process had exited; restarting");
    }

    HMODULE plugin_module = nullptr;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&ensure_ai_worker),
                            &plugin_module) || !plugin_module) {
        operational_log("WARN", "AI worker startup failed: plugin module path unavailable");
        return false;
    }

    std::array<wchar_t, 32768> module_path{};
    const DWORD length = GetModuleFileNameW(plugin_module, module_path.data(),
                                             static_cast<DWORD>(module_path.size()));
    if (length == 0 || length >= module_path.size()) {
        operational_log("WARN", "AI worker startup failed: plugin path could not be read");
        return false;
    }

    const auto worker_path =
        std::filesystem::path(module_path.data()).parent_path() / L"AntiSpamAI.exe";
    if (!std::filesystem::exists(worker_path)) {
        operational_log("WARN", "AI worker executable is missing beside plugin DLL");
        return false;
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(
        worker_path.c_str(), nullptr, nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW, nullptr, worker_path.parent_path().c_str(),
        &startup, &process);
    if (!created) {
        operational_log("WARN", std::string("AI worker startup failed win32_error=") +
            std::to_string(GetLastError()));
        return false;
    }
    CloseHandle(process.hThread);
    g_ai_worker_process = process.hProcess;
    operational_log("INFO", "AI worker process started");
    return true;
}

void stop_ai_worker() noexcept {
    std::lock_guard<std::mutex> guard(g_ai_worker_mutex);
    if (!g_ai_worker_process) return;

    beckyas::ai::Client client(std::chrono::milliseconds(500));
    std::string error;
    if (!client.shutdown(&error)) {
        operational_log("WARN", std::string("AI worker graceful shutdown failed: ") + error);
    }
    const DWORD wait = WaitForSingleObject(g_ai_worker_process, 2000);
    if (wait == WAIT_TIMEOUT) {
        operational_log("WARN", "AI worker did not exit after shutdown request; terminating");
        TerminateProcess(g_ai_worker_process, 1);
        WaitForSingleObject(g_ai_worker_process, 1000);
    }
    CloseHandle(g_ai_worker_process);
    g_ai_worker_process = nullptr;
    operational_log("INFO", "AI worker process stopped");
}

bool initialize_plugin() {
    // Becky! SDK: BKA_Alloc allocates callback-lifetime memory for filter parameters.
    const auto becky_module = GetModuleHandleW(nullptr);
    g_becky_alloc = becky_module
        ? reinterpret_cast<BeckyAllocFn>(GetProcAddress(becky_module, "BKA_Alloc"))
        : nullptr;
    g_becky_get_windows = becky_module
        ? reinterpret_cast<BeckyGetWindowHandlesFn>(GetProcAddress(becky_module, "BKA_GetWindowHandles"))
        : nullptr;
    g_becky_get_next_mail = becky_module
        ? reinterpret_cast<BeckyGetNextMailFn>(GetProcAddress(becky_module, "BKA_GetNextMail"))
        : nullptr;
    g_becky_get_source = becky_module
        ? reinterpret_cast<BeckyGetSourceFn>(GetProcAddress(becky_module, "BKA_GetSource"))
        : nullptr;
    g_becky_free = becky_module
        ? reinterpret_cast<BeckyFreeFn>(GetProcAddress(becky_module, "BKA_Free"))
        : nullptr;
    g_becky_register_command = becky_module
        ? reinterpret_cast<BeckyRegisterCommandFn>(GetProcAddress(becky_module, "BKA_RegisterCommand"))
        : nullptr;
    std::wstring path_error;
    if (!beckyas::plugin::prepare_data_directory(g_data_dir, &path_error)) {
        OutputDebugStringW((L"BeckyAntiSpam: " + path_error + L"\n").c_str());
        return false;
    }
    const std::wstring db_path = (g_data_dir / L"training.sqlite3").wstring();
    const int db_bytes = WideCharToMultiByte(CP_UTF8, 0, db_path.c_str(), -1, nullptr, 0, nullptr, nullptr);
    if (db_bytes <= 1) return false;
    std::string db_utf8(static_cast<std::size_t>(db_bytes), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, db_path.c_str(), -1, db_utf8.data(), db_bytes, nullptr, nullptr) <= 0) return false;
    db_utf8.pop_back();
    g_audit_log = g_data_dir / L"operation.log";
    g_debug_log = g_data_dir / L"test-detail.log";

    // UTF-8 rules: aliases separated by ';', then '|', then allowed domains separated by ';'.
    // Create a starter file only when absent; never overwrite user edits.
    const auto brand_file = g_data_dir / L"brand-domains.txt";
    if (!std::filesystem::exists(brand_file)) {
        std::ofstream seed(brand_file, std::ios::binary);
        if (seed) {
            seed << "# alias1;alias2|allowed-domain1;allowed-domain2\n"
                 << "American Express;AmericanExpress;アメリカン・エキスプレス;アメックス|americanexpress.com\n";
        }
    }
    std::vector<beckyas::BrandRule> brand_rules;
    {
        std::ifstream input(brand_file, std::ios::binary);
        std::string line;
        bool first_line = true;
        while (std::getline(input, line)) {
            if (first_line && line.size() >= 3 &&
                static_cast<unsigned char>(line[0]) == 0xEF &&
                static_cast<unsigned char>(line[1]) == 0xBB &&
                static_cast<unsigned char>(line[2]) == 0xBF) line.erase(0, 3);
            first_line = false;
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty() || line[0] == '#') continue;
            const auto separator = line.find('|');
            if (separator == std::string::npos) continue;
            beckyas::BrandRule rule;
            auto parse_list = [](const std::string& value, std::vector<std::string>& out) {
                std::size_t start = 0;
                while (start <= value.size()) {
                    const auto end = value.find(';', start);
                    auto item = value.substr(start, end == std::string::npos ? end : end - start);
                    const auto first = item.find_first_not_of(" \t");
                    const auto last = item.find_last_not_of(" \t");
                    if (first != std::string::npos) out.push_back(item.substr(first, last - first + 1));
                    if (end == std::string::npos) break;
                    start = end + 1;
                }
            };
            parse_list(line.substr(0, separator), rule.aliases);
            parse_list(line.substr(separator + 1), rule.allowed_domains);
            if (!rule.aliases.empty() && !rule.allowed_domains.empty())
                brand_rules.push_back(std::move(rule));
        }
    }

    const auto ini = g_data_dir / L"settings.ini";
    wchar_t ham_key[8] = L"A", spam_key[8] = L"S";
    GetPrivateProfileStringW(L"review", L"ham_key", L"A", ham_key, 8, ini.c_str());
    GetPrivateProfileStringW(L"review", L"spam_key", L"S", spam_key, 8, ini.c_str());
    g_ham_key = (ham_key[0] >= L'a' && ham_key[0] <= L'z')
        ? ham_key[0] - L'a' + L'A' : ham_key[0];
    g_spam_key = (spam_key[0] >= L'a' && spam_key[0] <= L'z')
        ? spam_key[0] - L'a' + L'A' : spam_key[0];
    g_log_settings.enabled = GetPrivateProfileIntW(L"logging", L"enabled", 1, ini.c_str()) != 0;
    g_log_settings.test_mode = GetPrivateProfileIntW(L"test_mode", L"enabled", 0, ini.c_str()) != 0;
    operational_log("INFO", std::string("startup build_id=") + kBuildId +
        " logging=" + (g_log_settings.enabled ? "on" : "off") + " test_mode=" +
        (g_log_settings.test_mode ? "on" : "off"));

    g_store = std::make_unique<beckyas::SqliteStore>(db_utf8);
    beckyas::Settings classifier_settings;
    classifier_settings.brand_rules = std::move(brand_rules);
    // Load the selected scoring profile. Recommended uses the engine defaults.
    wchar_t scoring_profile[64] = L"Recommended";
    GetPrivateProfileStringW(L"scoring", L"active_profile", L"Recommended",
        scoring_profile, static_cast<DWORD>(std::size(scoring_profile)), ini.c_str());
    std::wstring scoring_section = L"scoring.profile.";
    scoring_section += scoring_profile;
    classifier_settings.review_threshold = (std::clamp)(
        static_cast<int>(GetPrivateProfileIntW(scoring_section.c_str(), L"review_threshold", 30, ini.c_str())), 0, 99);
    classifier_settings.spam_threshold = (std::clamp)(
        static_cast<int>(GetPrivateProfileIntW(scoring_section.c_str(), L"spam_threshold", 60, ini.c_str())),
        classifier_settings.review_threshold + 1, 100);
    classifier_settings.bayes_max_score = (std::clamp)(
        static_cast<int>(GetPrivateProfileIntW(scoring_section.c_str(), L"bayes_max_score", 40, ini.c_str())), 0, 100);
    struct ScoreSetting { const char* id; const wchar_t* key; int fallback; };
    static constexpr ScoreSetting score_settings[] = {
        {"auth.spf_fail", L"spf_fail", 25}, {"auth.dkim_fail", L"dkim_fail", 20},
        {"auth.dmarc_fail", L"dmarc_fail", 25},
        {"header.return_path_mismatch", L"return_path_mismatch", 10},
        {"header.reply_to_mismatch", L"reply_to_mismatch", 5},
        {"brand.domain_mismatch.single", L"brand_domain_mismatch_single", 30},
        {"brand.domain_mismatch.both", L"brand_domain_mismatch_both", 35},
        {"brand.lookalike_domain", L"brand_lookalike_domain", 15},
        {"brand.url_domain_mismatch", L"brand_url_domain_mismatch", 15},
        {"content.account_lure", L"account_lure", 10},
        {"content.payment_lure", L"payment_lure", 10},
        {"content.delivery_lure", L"delivery_lure", 10},
        {"content.urgency", L"urgency", 5},
        {"content.lure_with_url", L"lure_with_url", 10},
        {"content.generic_lure_url", L"generic_lure_url", 0},
        {"content.call_to_action_url", L"call_to_action_url", 8},
        {"url.ip_literal", L"url_ip_literal", 20},
        {"url.punycode", L"url_punycode", 10},
        {"url.shortener", L"url_shortener", 8},
        {"url.multiple", L"url_multiple", 8}
    };
    for (const auto& item : score_settings) {
        const int value = (std::clamp)(
            static_cast<int>(GetPrivateProfileIntW(scoring_section.c_str(), item.key, item.fallback, ini.c_str())), 0, 100);
        classifier_settings.score_weights[item.id] = value;
    }
    classifier_settings.enable_header_analysis =
        GetPrivateProfileIntW(L"header_check", L"enabled", 0, ini.c_str()) != 0;
    classifier_settings.enable_authentication_rules = classifier_settings.enable_header_analysis;
    classifier_settings.enable_spf_check =
        GetPrivateProfileIntW(L"header_check", L"spf", 1, ini.c_str()) != 0;
    classifier_settings.enable_dkim_check =
        GetPrivateProfileIntW(L"header_check", L"dkim", 1, ini.c_str()) != 0;
    classifier_settings.enable_dmarc_check =
        GetPrivateProfileIntW(L"header_check", L"dmarc", 1, ini.c_str()) != 0;
    classifier_settings.enable_received_analysis =
        GetPrivateProfileIntW(L"header_check", L"received", 1, ini.c_str()) != 0;
    classifier_settings.enable_identity_analysis =
        GetPrivateProfileIntW(L"header_check", L"identity", 1, ini.c_str()) != 0;
    wchar_t trusted_authserv[256]{};
    GetPrivateProfileStringW(L"header_check", L"trusted_authserv_id", L"",
        trusted_authserv, 256, ini.c_str());
    const int authserv_bytes = WideCharToMultiByte(CP_UTF8, 0, trusted_authserv, -1,
        nullptr, 0, nullptr, nullptr);
    if (authserv_bytes > 1) {
        classifier_settings.trusted_authserv_id.resize(static_cast<std::size_t>(authserv_bytes));
        if (WideCharToMultiByte(CP_UTF8, 0, trusted_authserv, -1,
            classifier_settings.trusted_authserv_id.data(), authserv_bytes, nullptr, nullptr) > 0)
            classifier_settings.trusted_authserv_id.pop_back();
        else classifier_settings.trusted_authserv_id.clear();
    }
    wchar_t trusted_received_by[256]{};
    GetPrivateProfileStringW(L"header_check", L"trusted_received_by_host", L"",
        trusted_received_by, 256, ini.c_str());
    const int received_by_bytes = WideCharToMultiByte(CP_UTF8, 0, trusted_received_by, -1,
        nullptr, 0, nullptr, nullptr);
    if (received_by_bytes > 1) {
        classifier_settings.trusted_received_by_host.resize(static_cast<std::size_t>(received_by_bytes));
        if (WideCharToMultiByte(CP_UTF8, 0, trusted_received_by, -1,
            classifier_settings.trusted_received_by_host.data(), received_by_bytes, nullptr, nullptr) > 0)
            classifier_settings.trusted_received_by_host.pop_back();
        else classifier_settings.trusted_received_by_host.clear();
    }
    const int blacklist_provider = GetPrivateProfileIntW(L"blacklist", L"provider", 0, ini.c_str());
    const bool blacklist_ip = GetPrivateProfileIntW(L"blacklist", L"ip_enabled", 0, ini.c_str()) != 0;
    const bool blacklist_domain = GetPrivateProfileIntW(L"blacklist", L"domain_enabled", 0, ini.c_str()) != 0;
    const bool blacklist_local = GetPrivateProfileIntW(L"blacklist", L"local_enabled", 1, ini.c_str()) != 0;
    classifier_settings.enable_local_lists = blacklist_local;
    operational_log("INFO", std::string("header settings enabled=") +
        (classifier_settings.enable_header_analysis ? "on" : "off") +
        " trusted_authserv_configured=" +
        (classifier_settings.trusted_authserv_id.empty() ? "no" : "yes") +
        " spf=" + (classifier_settings.enable_spf_check ? "on" : "off") +
        " dkim=" + (classifier_settings.enable_dkim_check ? "on" : "off") +
        " dmarc=" + (classifier_settings.enable_dmarc_check ? "on" : "off") +
        " received=" + (classifier_settings.enable_received_analysis ? "on" : "off") +
        " identity=" + (classifier_settings.enable_identity_analysis ? "on" : "off") +
        " trusted_received_by_configured=" +
        (classifier_settings.trusted_received_by_host.empty() ? "no" : "yes"));
    operational_log("INFO", std::string("blacklist settings provider=") +
        std::to_string(blacklist_provider) + " ip=" + (blacklist_ip ? "on" : "off") +
        " domain=" + (blacklist_domain ? "on" : "off") +
        " local=" + (blacklist_local ? "on" : "off"));
    g_pipeline = std::make_unique<beckyas::MailPipeline>(*g_store, classifier_settings);
    std::string error;
    if (!g_pipeline->initialize(&error)) {
        operational_log("ERROR", "initialization failed: " + error);
        g_pipeline.reset(); g_store.reset(); return false;
    }
    operational_log("INFO", "pipeline initialized");
    return true;
}


void train_selected_messages(bool spam, const char* trigger) {
    try {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_pipeline && !initialize_plugin()) {
            operational_log("ERROR", "manual training skipped: pipeline unavailable");
            return;
        }
        if (!g_becky_get_next_mail || !g_becky_get_source || !g_becky_free) {
            operational_log("ERROR", "manual training skipped: Becky! mail APIs unavailable");
            return;
        }

        std::size_t selected = 0, trained = 0, reclassified = 0, duplicate = 0, failed = 0;
        int position = -1;
        for (std::size_t guard = 0; guard < 10000; ++guard) {
            std::array<char, 1024> mail_id{};
            const int next = g_becky_get_next_mail(position, mail_id.data(),
                                                   static_cast<int>(mail_id.size()), TRUE);
            if (next == -1) break;
            position = next;
            if (mail_id[0] == '\0') { ++failed; continue; }
            ++selected;

            LPSTR source = g_becky_get_source(mail_id.data());
            if (!source) { ++failed; continue; }
            const void* terminator = std::memchr(source, '\0', kMaxMessageBytes + 1);
            if (!terminator) {
                g_becky_free(source);
                ++failed;
                continue;
            }
            std::string raw(source, static_cast<const char*>(terminator) - source);
            g_becky_free(source);

            std::string error;
            const auto status = g_pipeline->train(raw, spam, nullptr, &error);
            switch (status) {
            case beckyas::TrainStatus::Trained: ++trained; break;
            case beckyas::TrainStatus::Reclassified: ++reclassified; break;
            case beckyas::TrainStatus::Duplicate: ++duplicate; break;
            case beckyas::TrainStatus::Error: ++failed; break;
            }
        }

        const char* label = spam ? "spam" : "ham";
        operational_log("INFO", std::string("manual training trigger=") + trigger +
            " label=" + label +
            " selected=" + std::to_string(selected) +
            " trained=" + std::to_string(trained) +
            " reclassified=" + std::to_string(reclassified) +
            " duplicate=" + std::to_string(duplicate) +
            " failed=" + std::to_string(failed));
    } catch (...) {
        operational_log("ERROR", std::string("manual training callback failed trigger=") + trigger);
    }
}

void CALLBACK menu_train_ham(HWND, LPARAM) {
    train_selected_messages(false, "context-menu");
}
void CALLBACK menu_train_spam(HWND, LPARAM) {
    train_selected_messages(true, "context-menu");
}

// Record the user's ground-truth label for selected messages. This is
// deliberately separate from train_selected_messages(): it updates only
// evaluation_labels and evaluation_results in one transaction; it never changes
// the Bayes training corpus.
void evaluate_selected_messages(bool expected_spam) {
    const char* expected = expected_spam ? "spam" : "ham";
    try {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_pipeline && !initialize_plugin()) {
            operational_log("ERROR", std::string("evaluation labeling skipped: pipeline unavailable label=") + expected);
            MessageBoxW(nullptr, L"判定エンジンを初期化できませんでした。",
                        L"Becky AntiSpam - 評価", MB_OK | MB_ICONERROR);
            return;
        }
        if (!g_becky_get_next_mail || !g_becky_get_source || !g_becky_free) {
            operational_log("ERROR", "evaluation labeling skipped: Becky! mail APIs unavailable");
            MessageBoxW(nullptr, L"Becky!のメール取得APIを利用できません。",
                        L"Becky AntiSpam - 評価", MB_OK | MB_ICONERROR);
            return;
        }

        std::size_t selected = 0, labeled = 0, failed = 0;
        std::size_t predicted_ham = 0, predicted_review = 0, predicted_spam = 0;
        std::size_t matched = 0, mismatched = 0;
        int position = -1;
        for (std::size_t guard = 0; guard < 10000; ++guard) {
            std::array<char, 1024> mail_id{};
            const int next = g_becky_get_next_mail(position, mail_id.data(),
                                                   static_cast<int>(mail_id.size()), TRUE);
            if (next == -1) break;
            position = next;
            if (mail_id[0] == '\0') { ++failed; continue; }
            ++selected;

            LPSTR source = g_becky_get_source(mail_id.data());
            if (!source) { ++failed; continue; }
            const void* terminator = std::memchr(source, '\0', kMaxMessageBytes + 1);
            if (!terminator) {
                g_becky_free(source);
                ++failed;
                continue;
            }
            std::string raw(source, static_cast<const char*>(terminator) - source);
            g_becky_free(source);

            beckyas::ParsedMail parsed;
            beckyas::Result result;
            std::string error;
            if (!g_pipeline->analyze(raw, parsed, result, &error)) {
                ++failed;
                operational_log("WARN", std::string("evaluation analysis failed label=") + expected + ": " + error);
                continue;
            }

            // Hash exactly the same raw source representation used by train().
            // Upsert permits correcting a previously assigned evaluation label.
            const auto message_hash = beckyas::sha256_hex(raw);
            const auto& evaluation_model = g_pipeline->model();
            if (!g_store->record_evaluation_result(
                    message_hash, expected_spam, static_cast<int>(result.verdict),
                    result.score, result.bayes_probability,
                    evaluation_model.ham_samples(), evaluation_model.spam_samples(),
                    result.bayes_correlation.probability,
                    result.bayes_correlation.evidence_log_odds,
                    result.bayes_correlation.features, &error)) {
                ++failed;
                operational_log("WARN", std::string("evaluation result save failed label=") + expected + ": " + error);
                continue;
            }
            // Store only aggregate token statistics and rule identifiers; never persist token text.
            const auto eval_tokens = beckyas::tokenize(beckyas::classifier_text(parsed.message));
            beckyas::EvaluationDiagnostics diag;
            diag.token_count = eval_tokens.size();
            diag.known_token_count = evaluation_model.known_token_count(eval_tokens);
            for (const auto& token : eval_tokens) {
                const bool ascii = std::all_of(token.begin(), token.end(),
                    [](unsigned char c) { return c < 0x80; });
                if (ascii) ++diag.ascii_tokens; else ++diag.non_ascii_tokens;
            }
            diag.findings = result.findings;
            std::string diag_error;
            if (!g_store->record_evaluation_diagnostics(message_hash, diag, &diag_error))
                operational_log("WARN", "evaluation diagnostics save failed: " + diag_error);
            ++labeled;

            const char* verdict = "Ham";
            if (result.verdict == beckyas::Verdict::Spam) {
                ++predicted_spam;
                verdict = "Spam";
            } else if (result.verdict == beckyas::Verdict::Review) {
                ++predicted_review;
                verdict = "Review";
            } else {
                ++predicted_ham;
            }
            const bool exact_match =
                (!expected_spam && result.verdict == beckyas::Verdict::Ham) ||
                (expected_spam && result.verdict == beckyas::Verdict::Spam);
            if (exact_match) ++matched;
            else ++mismatched;

            const auto bayes_percent = static_cast<int>(
                result.bayes_probability * 100.0 + 0.5);
            const auto corr_percent = static_cast<int>(
                result.bayes_correlation.probability * 100.0 + 0.5);
            operational_log("INFO", std::string("evaluation result saved=paired label=") + expected +
                " predicted=" + verdict +
                " score=" + std::to_string(result.score) +
                " bayes_probability=" + std::to_string(bayes_percent) + "%" +
                " bayes_scoring_probability=" + std::to_string(static_cast<int>(
                    result.bayes_scoring_probability * 100.0 + 0.5)) + "%" +
                " bayes_corr_probability=" + std::to_string(corr_percent) + "%" +
                " bayes_corr_evidence_log_odds=" +
                    std::to_string(result.bayes_correlation.evidence_log_odds) +
                " bayes_corr_features=" + std::to_string(result.bayes_correlation.features) +
                " findings=" + std::to_string(result.findings.size()) +
                " training=unchanged");
        }

        beckyas::BayesProbabilityMetrics probability_metrics;
        std::string metrics_error;
        if (g_store->get_bayes_probability_metrics(probability_metrics, &metrics_error)) {
            if (probability_metrics.samples > 0) {
                operational_log("INFO", std::string("bayes probability comparison samples=") +
                    std::to_string(probability_metrics.samples) +
                    " spam_samples=" + std::to_string(probability_metrics.spam_samples) +
                    " ham_samples=" + std::to_string(probability_metrics.ham_samples) +
                    " current_brier=" + std::to_string(probability_metrics.current_brier_score) +
                    " correlation_brier=" + std::to_string(probability_metrics.correlation_brier_score) +
                    " brier_delta=" + std::to_string(
                        probability_metrics.correlation_brier_score -
                        probability_metrics.current_brier_score) +
                    " current_log_loss=" + std::to_string(probability_metrics.current_log_loss) +
                    " correlation_log_loss=" + std::to_string(probability_metrics.correlation_log_loss) +
                    " log_loss_delta=" + std::to_string(
                        probability_metrics.correlation_log_loss -
                        probability_metrics.current_log_loss));
            } else {
                operational_log("INFO", "bayes probability comparison pending: no paired shadow evaluations");
            }
        } else {
            operational_log("WARN", "bayes probability comparison unavailable: " + metrics_error);
        }

        beckyas::EvaluationAnalysis analysis;
        std::string analysis_error;
        if (g_store->get_evaluation_analysis(analysis, &analysis_error)) {
            operational_log("INFO", std::string("evaluation analysis samples=") +
                std::to_string(analysis.labeled_samples) + " ham=" + std::to_string(analysis.ham_samples) +
                " spam=" + std::to_string(analysis.spam_samples) +
                " false_positive_spam=" + std::to_string(analysis.false_positive_spam) +
                " false_positive_review=" + std::to_string(analysis.false_positive_review) +
                " false_negative_ham=" + std::to_string(analysis.false_negative_ham) +
                " spam_review=" + std::to_string(analysis.spam_review) +
                " fp_avg_bayes=" + std::to_string(analysis.false_positive_avg_bayes) +
                " fp_avg_shadow=" + std::to_string(analysis.false_positive_avg_shadow) +
                " fp_shadow_paired_samples=" + std::to_string(analysis.false_positive_shadow_paired_samples) +
                " fp_paired_avg_bayes=" + std::to_string(analysis.false_positive_paired_avg_bayes) +
                " fp_paired_avg_shadow=" + std::to_string(analysis.false_positive_paired_avg_shadow) +
                " fp_unknown_token_ratio=" + std::to_string(analysis.false_positive_avg_unknown_ratio) +
                " fn_avg_bayes=" + std::to_string(analysis.false_negative_avg_bayes) +
                " fn_avg_shadow=" + std::to_string(analysis.false_negative_avg_shadow) +
                " fn_unknown_token_ratio=" + std::to_string(analysis.false_negative_avg_unknown_ratio) +
                " fp_non_ascii_token_ratio=" + std::to_string(analysis.false_positive_avg_non_ascii_ratio) +
                " fp_spam_prior=" + std::to_string(analysis.false_positive_avg_spam_prior) +
                " fp_extreme_bayes_count=" + std::to_string(analysis.false_positive_extreme_bayes) +
                " fp_shadow_reduced_count=" + std::to_string(analysis.false_positive_shadow_reduced));
            for (const auto& rule : analysis.false_positive_rules) {
                const double spam_rate = rule.ham_hits == 0 ? 0.0 :
                    static_cast<double>(rule.false_positive_spam_hits) /
                    static_cast<double>(rule.ham_hits);
                operational_log("INFO", std::string("evaluation false-positive rule=") + rule.rule +
                    " ham_hits=" + std::to_string(rule.ham_hits) +
                    " spam_hits=" + std::to_string(rule.false_positive_spam_hits) +
                    " review_hits=" + std::to_string(rule.false_positive_review_hits) +
                    " spam_false_positive_rate=" + std::to_string(spam_rate));
            }
            std::string tokenizer_candidate = "no_false_positive_samples";
            if (analysis.false_positive_spam > 0) {
                if (analysis.false_positive_avg_unknown_ratio >= 0.50 &&
                    analysis.false_positive_avg_non_ascii_ratio >= 0.50)
                    tokenizer_candidate = "review_japanese_ngram_and_compound_coverage";
                else if (analysis.false_positive_avg_unknown_ratio >= 0.50)
                    tokenizer_candidate = "review_unknown_token_normalization_and_segmentation";
                else if (analysis.false_positive_avg_unknown_ratio >= 0.25)
                    tokenizer_candidate = "review_rare_token_and_vocabulary_retention";
                else
                    tokenizer_candidate = "no_strong_tokenizer_bias_detected";
            }
            operational_log("INFO", "evaluation tokenizer improvement candidate=" + tokenizer_candidate);
        } else {
            operational_log("WARN", "evaluation analysis unavailable: " + analysis_error);
        }

        operational_log("INFO", std::string("evaluation labeling completed label=") + expected +
            " selected=" + std::to_string(selected) +
            " labeled=" + std::to_string(labeled) +
            " saved_results=" + std::to_string(labeled) +
            " failed_results=" + std::to_string(failed) +
            " predicted_ham=" + std::to_string(predicted_ham) +
            " predicted_review=" + std::to_string(predicted_review) +
            " predicted_spam=" + std::to_string(predicted_spam) +
            " exact_match=" + std::to_string(matched) +
            " mismatch_or_review=" + std::to_string(mismatched) +
            " failed=" + std::to_string(failed) +
            " training=unchanged");

        // Successful evaluation is recorded in the operational log above.
        // Do not show a modal completion dialog for routine bulk labeling.
    } catch (...) {
        operational_log("ERROR", std::string("evaluation labeling callback failed label=") + expected);
        MessageBoxW(nullptr, L"評価ラベルの登録中に予期しないエラーが発生しました。",
                    L"Becky AntiSpam - 評価", MB_OK | MB_ICONERROR);
    }
}

void CALLBACK menu_evaluate_ham(HWND, LPARAM) {
    evaluate_selected_messages(false);
}
void CALLBACK menu_evaluate_spam(HWND, LPARAM) {
    evaluate_selected_messages(true);
}

void CALLBACK menu_show_evaluation_summary(HWND hwnd, LPARAM) {
    try {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_pipeline && !initialize_plugin()) {
            MessageBoxW(hwnd, L"判定エンジンを初期化できませんでした。",
                        L"Becky AntiSpam - 評価結果", MB_OK | MB_ICONERROR);
            return;
        }
        if (!g_store) {
            MessageBoxW(hwnd, L"評価データベースを利用できません。",
                        L"Becky AntiSpam - 評価結果", MB_OK | MB_ICONERROR);
            return;
        }

        beckyas::EvaluationAnalysis analysis;
        std::string error;
        if (!g_store->get_evaluation_analysis(analysis, &error)) {
            operational_log("WARN", "evaluation summary unavailable: " + error);
            MessageBoxW(hwnd, L"評価結果を読み込めませんでした。",
                        L"Becky AntiSpam - 評価結果", MB_OK | MB_ICONERROR);
            return;
        }

        const auto percent = [](std::size_t count, std::size_t total) {
            if (total == 0) return std::wstring(L"-");
            const int value = static_cast<int>(
                100.0 * static_cast<double>(count) / static_cast<double>(total) + 0.5);
            return std::to_wstring(value) + L"%";
        };
        const auto ham_errors = analysis.false_positive_spam + analysis.false_positive_review;
        const auto spam_errors = analysis.false_negative_ham + analysis.spam_review;

        std::wstring report =
            L"評価済みメール: " + std::to_wstring(analysis.labeled_samples) + L" 件\r\n" +
            L"  正常メール: " + std::to_wstring(analysis.ham_samples) + L" 件\r\n" +
            L"  迷惑メール: " + std::to_wstring(analysis.spam_samples) + L" 件\r\n\r\n" +
            L"【正常メールの誤判定】\r\n" +
            L"  Spam判定: " + std::to_wstring(analysis.false_positive_spam) + L" 件\r\n" +
            L"  Review判定: " + std::to_wstring(analysis.false_positive_review) + L" 件\r\n" +
            L"  誤判定率: " + percent(ham_errors, analysis.ham_samples) + L"\r\n\r\n" +
            L"【迷惑メールの見逃し】\r\n" +
            L"  Ham判定: " + std::to_wstring(analysis.false_negative_ham) + L" 件\r\n" +
            L"  Review判定: " + std::to_wstring(analysis.spam_review) + L" 件\r\n" +
            L"  見逃し・保留率: " + percent(spam_errors, analysis.spam_samples) + L"\r\n";

        beckyas::BayesProbabilityMetrics metrics;
        std::string metrics_error;
        if (g_store->get_bayes_probability_metrics(metrics, &metrics_error) &&
            metrics.samples > 0) {
            report += L"\r\n【Bayes確率の比較】\r\n";
            report += L"  比較対象: " + std::to_wstring(metrics.samples) + L" 件\r\n";
            report += L"  現行 Brier score: " +
                std::to_wstring(metrics.current_brier_score).substr(0, 8) + L"\r\n";
            report += L"  相関補正 Brier score: " +
                std::to_wstring(metrics.correlation_brier_score).substr(0, 8) + L"\r\n";
            report += L"  ※ Brier score は小さいほど良好です。\r\n";
        }

        if (!analysis.false_positive_rules.empty()) {
            report += L"\r\n【正常メールで検出された主なルール（判定との共起）】\r\n";
            report += L"  ※検出件数は判定原因を示しません。加点あり／0点を分けて表示します。\r\n";
            for (const auto& rule : analysis.false_positive_rules) {
                const int rule_id_size = static_cast<int>(rule.rule.size());
                const int needed = rule_id_size > 0
                    ? MultiByteToWideChar(CP_UTF8, 0, rule.rule.data(),
                        rule_id_size, nullptr, 0) : 0;
                if (needed <= 0) continue;
                std::wstring rule_name(static_cast<std::size_t>(needed), L'\0');
                MultiByteToWideChar(CP_UTF8, 0, rule.rule.data(), rule_id_size,
                                    rule_name.data(), needed);
                report += L"  " + rule_name + L": Spam判定と共起 " +
                    std::to_wstring(rule.false_positive_spam_hits) + L"件 / 検出 " +
                    std::to_wstring(rule.ham_hits) + L"件";
                report += L" / 加点あり " +
                    std::to_wstring(rule.false_positive_spam_positive_score_hits) + L"件";
                report += L"（加点合計 " +
                    std::to_wstring(rule.false_positive_spam_positive_score_total) + L"点）";
                if (rule.false_positive_spam_zero_score_hits > 0)
                    report += L" / 0点 " +
                        std::to_wstring(rule.false_positive_spam_zero_score_hits) + L"件";
                report += L"\r\n";
            }
        }

        // Simulate nearby threshold combinations against the same labeled scores.
        // This is read-only and never writes settings or changes mail verdicts.
        const auto ini = g_data_dir / L"settings.ini";
        wchar_t profile[64] = L"Recommended";
        GetPrivateProfileStringW(L"scoring", L"active_profile", L"Recommended",
            profile, static_cast<DWORD>(std::size(profile)), ini.c_str());
        std::wstring section = L"scoring.profile.";
        section += profile;
        const int current_review = (std::clamp)(
            static_cast<int>(GetPrivateProfileIntW(section.c_str(), L"review_threshold", 30, ini.c_str())),
            0, 99);
        const int current_spam = (std::clamp)(
            static_cast<int>(GetPrivateProfileIntW(section.c_str(), L"spam_threshold", 60, ini.c_str())),
            current_review + 1, 100);
        // Leave one positive-score rule out at a time. The store excludes
        // rows whose saved score/verdict cannot be reconstructed from findings.
        std::vector<beckyas::RuleCounterfactualMetrics> rule_simulations;
        std::string rule_simulation_error;
        if (g_store->simulate_evaluation_rule_removal(
                rule_simulations, current_review, current_spam, &rule_simulation_error) &&
            !rule_simulations.empty()) {
            report += L"\r\n【ルール単独除外シミュレーション】\r\n";
            report += L"  各ルールの加点だけを個別に0点にした場合（他のルールは現状維持）\r\n";
            report += L"  ルール | 対象件数 | 正常Spam(現状→除外後) | 正常Review | 正常Ham | 迷惑Ham | 迷惑Review\r\n";
            for (const auto& item : rule_simulations) {
                const int bytes = static_cast<int>(item.rule.size());
                const int needed = bytes > 0
                    ? MultiByteToWideChar(CP_UTF8, 0, item.rule.data(), bytes, nullptr, 0) : 0;
                if (needed <= 0) continue;
                std::wstring name(static_cast<std::size_t>(needed), L'\0');
                MultiByteToWideChar(CP_UTF8, 0, item.rule.data(), bytes, name.data(), needed);
                const auto reduced = item.ham_spam_before > item.ham_as_spam
                    ? item.ham_spam_before - item.ham_as_spam : 0;
                report += L"  " + name + L" | " +
                    std::to_wstring(item.eligible_samples) + L" | " +
                    std::to_wstring(item.ham_spam_before) + L"→" +
                    std::to_wstring(item.ham_as_spam) + L"（-" +
                    std::to_wstring(reduced) + L"） | " +
                    std::to_wstring(item.ham_as_review) + L" | " +
                    std::to_wstring(item.ham_as_ham) + L" | " +
                    std::to_wstring(item.spam_as_ham) + L" | " +
                    std::to_wstring(item.spam_as_review) + L"\r\n";
            }
            report += L"  ※評価DBのルール加点合計と保存スコアが一致するメールのみ対象。\r\n";
            report += L"  ※複数ルールの同時変更効果ではありません。設定・学習データは変更しません。\r\n";
        } else if (!rule_simulation_error.empty()) {
            operational_log("WARN", "rule counterfactual simulation failed: " + rule_simulation_error);
        }

        // Read-only staged reductions for the three highest-interest scoring rules.
        // Percentages describe how much of that rule's positive contribution is removed.
        const std::vector<std::string> staged_rules{
            "bayes.probability", "content.generic_lure_url", "url.ip_literal"};
        const std::vector<int> reduction_levels{25, 50, 75, 100};
        report += L"\r\n【主要ルール段階的加点削減シミュレーション】\r\n";
        report += L"  各ルールの加点を指定割合だけ減らした場合（他ルールは現状維持）\r\n";
        report += L"  ルール | 削減率 | 対象件数 | 正常Spam | 正常Review | 正常Ham | 迷惑Ham | 迷惑Review | 迷惑Spam\r\n";
        bool staged_simulation_failed = false;
        for (const auto& rule : staged_rules) {
            for (const int reduction : reduction_levels) {
                beckyas::RuleCounterfactualMetrics item;
                std::string staged_error;
                if (!g_store->simulate_evaluation_rule_reduction(
                        item, rule, reduction, current_review, current_spam, &staged_error)) {
                    operational_log("WARN", "staged rule reduction simulation failed: " + staged_error);
                    staged_simulation_failed = true;
                    break;
                }
                const int bytes = static_cast<int>(item.rule.size());
                const int needed = bytes > 0
                    ? MultiByteToWideChar(CP_UTF8, 0, item.rule.data(), bytes, nullptr, 0) : 0;
                if (needed <= 0) continue;
                std::wstring name(static_cast<std::size_t>(needed), L'\0');
                MultiByteToWideChar(CP_UTF8, 0, item.rule.data(), bytes, name.data(), needed);
                report += L"  " + name + L" | " + std::to_wstring(reduction) + L"% | " +
                    std::to_wstring(item.eligible_samples) + L" | " +
                    std::to_wstring(item.ham_as_spam) + L" | " +
                    std::to_wstring(item.ham_as_review) + L" | " +
                    std::to_wstring(item.ham_as_ham) + L" | " +
                    std::to_wstring(item.spam_as_ham) + L" | " +
                    std::to_wstring(item.spam_as_review) + L" | " +
                    std::to_wstring(item.spam_as_spam) + L"\r\n";
            }
            if (staged_simulation_failed) break;
        }
        report += L"  ※保存スコアをルール加点合計から再構成できる評価メールのみ対象。\r\n";
        report += L"  ※強制Spam判定・不完全な診断データは対象外。設定・学習データ・メールは変更しません。\r\n";

        std::vector<int> review_candidates{
            (std::max)(0, current_review - 10), current_review,
            (std::min)(99, current_review + 10)};
        std::vector<int> spam_candidates{
            (std::max)(current_review + 1, current_spam - 10), current_spam,
            (std::min)(100, current_spam + 10)};
        std::sort(review_candidates.begin(), review_candidates.end());
        review_candidates.erase(std::unique(review_candidates.begin(), review_candidates.end()),
                                review_candidates.end());
        std::sort(spam_candidates.begin(), spam_candidates.end());
        spam_candidates.erase(std::unique(spam_candidates.begin(), spam_candidates.end()),
                              spam_candidates.end());

        report += L"\r\n【判定閾値シミュレーション】\r\n";
        report += L"  現行閾値: Review " + std::to_wstring(current_review) +
            L" / Spam " + std::to_wstring(current_spam) + L"\r\n";
        report += L"  Review/Spam閾値を前後10点ずつ変えた場合:\r\n";
        report += L"  Review/Spam | 正常Spam | 正常Review | 迷惑Ham | 迷惑Review\r\n";
        for (const int review_threshold : review_candidates) {
            for (const int spam_threshold : spam_candidates) {
                if (spam_threshold <= review_threshold) continue;
                beckyas::EvaluationThresholdMetrics simulated;
                std::string simulation_error;
                if (!g_store->simulate_evaluation_thresholds(
                        review_threshold, spam_threshold, simulated, &simulation_error)) {
                    operational_log("WARN", "threshold simulation failed: " + simulation_error);
                    continue;
                }
                const bool current = review_threshold == current_review &&
                                     spam_threshold == current_spam;
                report += current ? L"* " : L"  ";
                report += std::to_wstring(review_threshold) + L"/" +
                    std::to_wstring(spam_threshold) + L" | " +
                    std::to_wstring(simulated.ham_as_spam) + L" | " +
                    std::to_wstring(simulated.ham_as_review) + L" | " +
                    std::to_wstring(simulated.spam_as_ham) + L" | " +
                    std::to_wstring(simulated.spam_as_review) + L"\r\n";
            }
        }
        report += L"  * は現行設定。評価済みメールの保存スコアを再分類した参考値です。\r\n";
        report += L"  設定・学習データ・メール本文は変更しません。\r\n";

        MessageBoxW(hwnd, report.c_str(), L"Becky AntiSpam - 評価結果",
                    MB_OK | MB_ICONINFORMATION);
    } catch (...) {
        operational_log("ERROR", "evaluation summary dialog failed");
        MessageBoxW(hwnd, L"評価結果の表示中にエラーが発生しました。",
                    L"Becky AntiSpam - 評価結果", MB_OK | MB_ICONERROR);
    }
}

// Re-run the classifier for already stored selected messages. This is a
// read-only operation: it does not train, relabel, move, delete, or rewrite mail.
void reclassify_selected_messages() {
    std::vector<std::string> messages;
    std::filesystem::path ini;
    int dbl_provider = 0;
    bool dbl_enabled = false;
    std::string dqs_key;
    int review_threshold = 30;
    int spam_threshold = 60;
    std::size_t ham_samples = 0;
    std::size_t spam_samples = 0;
    try {
        {
            std::lock_guard<std::mutex> lock(g_mutex);
            if (!g_pipeline && !initialize_plugin()) {
                MessageBoxW(nullptr, L"判定エンジンを初期化できませんでした。",
                            L"Becky AntiSpam - 再判定", MB_OK | MB_ICONERROR);
                return;
            }
            if (!g_becky_get_next_mail || !g_becky_get_source || !g_becky_free) {
                MessageBoxW(nullptr, L"Becky!のメール取得APIを利用できません。",
                            L"Becky AntiSpam - 再判定", MB_OK | MB_ICONERROR);
                return;
            }
            int position = -1;
            for (std::size_t guard = 0; guard < 10000; ++guard) {
                std::array<char, 1024> mail_id{};
                const int next = g_becky_get_next_mail(position, mail_id.data(),
                    static_cast<int>(mail_id.size()), TRUE);
                if (next == -1) break;
                position = next;
                if (mail_id[0] == '\0') continue;
                LPSTR source = g_becky_get_source(mail_id.data());
                if (!source) continue;
                const void* terminator = std::memchr(source, '\0', kMaxMessageBytes + 1);
                if (terminator) messages.emplace_back(source,
                    static_cast<const char*>(terminator) - source);
                g_becky_free(source);
            }
            ini = g_data_dir / L"settings.ini";
            dbl_provider = GetPrivateProfileIntW(L"blacklist", L"provider", 0, ini.c_str());
            dbl_enabled = GetPrivateProfileIntW(L"blacklist", L"domain_enabled", 0, ini.c_str()) != 0;
            if (dbl_enabled && dbl_provider == 2) dqs_key = read_spamhaus_dqs_key(ini);

            wchar_t profile[64] = L"Recommended";
            GetPrivateProfileStringW(L"scoring", L"active_profile", L"Recommended",
                profile, static_cast<DWORD>(std::size(profile)), ini.c_str());
            std::wstring scoring_section = L"scoring.profile.";
            scoring_section += profile;
            review_threshold = (std::clamp)(
                static_cast<int>(GetPrivateProfileIntW(
                    scoring_section.c_str(), L"review_threshold", 30, ini.c_str())), 0, 99);
            spam_threshold = (std::clamp)(
                static_cast<int>(GetPrivateProfileIntW(
                    scoring_section.c_str(), L"spam_threshold", 60, ini.c_str())),
                review_threshold + 1, 100);
            const auto& model = g_pipeline->model();
            ham_samples = model.ham_samples();
            spam_samples = model.spam_samples();
        }

        if (messages.empty()) {
            if (!dqs_key.empty()) SecureZeroMemory(dqs_key.data(), dqs_key.size());
            MessageBoxW(nullptr, L"再判定するメールが選択されていません。",
                        L"Becky AntiSpam - 再判定", MB_OK | MB_ICONINFORMATION);
            return;
        }

        std::size_t spam = 0, review = 0, ham = 0, failed = 0, lookup_incomplete = 0;
        std::wstring detail_report;
        std::size_t detailed_messages = 0;
        const auto to_wide = [](const std::string& value) {
            if (value.empty()) return std::wstring{};
            const int needed = MultiByteToWideChar(CP_UTF8, 0, value.data(),
                static_cast<int>(value.size()), nullptr, 0);
            if (needed <= 0) return std::wstring(L"(文字列変換不可)");
            std::wstring converted(static_cast<std::size_t>(needed), L'\0');
            MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()),
                                converted.data(), needed);
            for (auto& ch : converted) if (ch == L'\r' || ch == L'\n') ch = L' ';
            return converted;
        };
        for (const auto& raw : messages) {
            beckyas::ParsedMail parsed;
            beckyas::Result result;
            std::string error;
            bool analyzed = false;
            {
                std::lock_guard<std::mutex> lock(g_mutex);
                if (g_pipeline) analyzed = g_pipeline->analyze(raw, parsed, result, &error);
            }
            if (!analyzed) {
                ++failed;
                continue;
            }

            bool dbl_force_spam = false;
            std::size_t dbl_strict_hits = 0;
            std::size_t dbl_abused_legit_hits = 0;
            int dbl_score_added = 0;
            const bool dbl_active = dbl_enabled && (dbl_provider == 1 || dbl_provider == 2);
            bool dbl_no_target_hosts = false;
            bool dbl_key_missing = false;
            bool dbl_timed_out = false;
            std::size_t dbl_hosts_count = 0;
            std::size_t dbl_queried = 0;
            std::size_t dbl_lookup_errors = 0;
            if (dbl_active) {
                const auto hosts = beckyas::extract_dbl_url_hosts(
                    parsed.message.body + "\n" + parsed.message.html_source, 20);
                dbl_hosts_count = hosts.size();
                if (hosts.empty()) {
                    dbl_no_target_hosts = true;
                } else if (dbl_provider == 2 && dqs_key.empty()) {
                    dbl_key_missing = true;
                    ++lookup_incomplete;
                } else {
                    // Apply the timeout per message, not to the entire selected
                    // batch. A slow first message must not make later messages
                    // appear as DBL lookup failures without being queried.
                    constexpr unsigned int kPerMessageDblTimeoutMs = 1500;
                    const auto dbl = beckyas::check_spamhaus_dbl(
                        hosts, dbl_provider, dqs_key, kPerMessageDblTimeoutMs);
                    dbl_queried = dbl.queried;
                    dbl_lookup_errors = dbl.lookup_errors;
                    dbl_timed_out = dbl.timed_out;
                    dbl_force_spam = dbl.force_spam;
                    dbl_strict_hits = dbl.strict_hits;
                    dbl_abused_legit_hits = dbl.abused_legit_hits;
                    if (dbl_force_spam) {
                        result.verdict = beckyas::Verdict::Spam;
                        result.findings.push_back({"spamhaus.dbl.force_spam", 0,
                            "Spamhaus DBLの強制Spam対象ドメインに一致"});
                    }
                    if (dbl.score > 0) {
                        dbl_score_added = dbl.score;
                        result.score = (std::min)(100, result.score + dbl.score);
                        result.findings.push_back({"spamhaus.dbl.abused_legitimate",
                            dbl.score, "Spamhaus DBLの悪用された正規ドメインに一致"});
                        if (result.score >= spam_threshold) result.verdict = beckyas::Verdict::Spam;
                        else if (result.score >= review_threshold &&
                                 result.verdict == beckyas::Verdict::Ham)
                            result.verdict = beckyas::Verdict::Review;
                    }
                    if (dbl.lookup_errors > 0 || dbl.timed_out) ++lookup_incomplete;
                }
            }

            if (result.verdict == beckyas::Verdict::Spam) ++spam;
            else if (result.verdict == beckyas::Verdict::Review) ++review;
            else ++ham;

            // Show a bounded per-message explanation in this local dialog only.
            if (detailed_messages < 10) {
                const wchar_t* verdict_name =
                    result.verdict == beckyas::Verdict::Spam ? L"Spam" :
                    result.verdict == beckyas::Verdict::Review ? L"Review" : L"Ham";
                detail_report += L"\r\n【" + std::to_wstring(detailed_messages + 1) +
                    L"】" + to_wide(parsed.message.subject) + L"\r\n";
                detail_report += L"  判定: " + std::wstring(verdict_name) +
                    L" / スコア: " + std::to_wstring(result.score) + L"\r\n";
                detail_report += L"  Bayes確率(未補正): " +
                    std::to_wstring(static_cast<int>(result.bayes_probability * 100.0 + 0.5)) +
                    L"% / 判定用(相関補正): " +
                    std::to_wstring(static_cast<int>(
                        result.bayes_scoring_probability * 100.0 + 0.5)) + L"%\r\n";
                bool explicit_force_reason = false;
                if (dbl_force_spam) {
                    detail_report += L"  強制Spam判定: Spamhaus DBL（厳格ブロック対象 " +
                        std::to_wstring(dbl_strict_hits) + L"件）\r\n";
                    explicit_force_reason = true;
                }
                if (dbl_active) {
                    const wchar_t* dbl_status = dbl_no_target_hosts ? L"対象URLドメインなし" :
                        dbl_key_missing ? L"未完了（DQSキーなし）" :
                        (dbl_timed_out || dbl_lookup_errors > 0) ? L"一部未完了" : L"完了";
                    detail_report += L"  DBL照会: " + std::wstring(dbl_status) +
                        L"（対象ドメイン " + std::to_wstring(dbl_hosts_count) +
                        L" / 照会済み " + std::to_wstring(dbl_queried) +
                        L" / 厳格ブロック " + std::to_wstring(dbl_strict_hits) +
                        L" / 悪用正規 " + std::to_wstring(dbl_abused_legit_hits) +
                        L" / エラー " + std::to_wstring(dbl_lookup_errors) +
                        L" / timeout " + (dbl_timed_out ? L"あり" : L"なし") +
                        L"）\r\n";
                } else {
                    detail_report += L"  DBL照会: 無効または未設定\r\n";
                }
                if (dbl_score_added > 0) {
                    detail_report += L"  Spamhaus DBL加点: +" +
                        std::to_wstring(dbl_score_added) + L"点（悪用された正規ドメイン " +
                        std::to_wstring(dbl_abused_legit_hits) + L"件）\r\n";
                }
                for (const auto& finding : result.findings) {
                    if (finding.rule == "local.blocked_sender" ||
                        finding.rule == "local.blocked_domain" ||
                        finding.rule == "local.malicious_url_domain") {
                        detail_report += L"  強制Spam判定: " + to_wide(finding.reason) + L"\r\n";
                        explicit_force_reason = true;
                    }
                }
                if (result.verdict == beckyas::Verdict::Spam &&
                    result.score < spam_threshold && !explicit_force_reason) {
                    detail_report += L"  警告: Spam閾値未満でSpam判定。強制判定の理由を特定できません。\r\n";
                }
                detail_report += L"  Spam閾値まで: " +
                    std::to_wstring((std::max)(0, spam_threshold - result.score)) +
                    L"点 / 学習件数: 正常 " + std::to_wstring(ham_samples) +
                    L"・迷惑 " + std::to_wstring(spam_samples) + L"\r\n";
                if (result.findings.empty()) {
                    detail_report += L"  検出ルール: なし\r\n";
                } else {
                    detail_report += L"  検出ルール:\r\n";
                    std::size_t shown_findings = 0;
                    for (const auto& finding : result.findings) {
                        if (shown_findings++ >= 4) break;
                        detail_report += L"    " + to_wide(finding.rule) + L" (" +
                            (finding.score >= 0 ? L"+" : L"") +
                            std::to_wstring(finding.score) + L"): " +
                            to_wide(finding.reason) + L"\r\n";
                    }
                    if (result.findings.size() > 4)
                        detail_report += L"    …ほか " +
                            std::to_wstring(result.findings.size() - 4) + L" ルール\r\n";
                }
                ++detailed_messages;
            }
        }
        if (!dqs_key.empty()) SecureZeroMemory(dqs_key.data(), dqs_key.size());

        std::wstring summary =
            L"選択メール: " + std::to_wstring(messages.size()) + L" 件\r\n" +
            L"迷惑メール (Spam): " + std::to_wstring(spam) + L" 件\r\n" +
            L"要確認 (Review): " + std::to_wstring(review) + L" 件\r\n" +
            L"正常 (Ham): " + std::to_wstring(ham) + L" 件\r\n" +
            L"判定エラー: " + std::to_wstring(failed) + L" 件\r\n" +
            L"DBL照会未完了: " + std::to_wstring(lookup_incomplete) + L" 件\r\n" +
            L"判定閾値: Review " + std::to_wstring(review_threshold) +
            L" / Spam " + std::to_wstring(spam_threshold) + L"\r\n" +
            L"Bayes学習件数: 正常 " + std::to_wstring(ham_samples) +
            L" / 迷惑 " + std::to_wstring(spam_samples) + L"\r\n\r\n" +
            L"メールの移動・削除・学習・内容変更は行っていません。";
        if (!detail_report.empty()) {
            summary += L"\r\n\r\n【メール別の判定詳細（最大10件）】" + detail_report;
            if (messages.size() > detailed_messages)
                summary += L"\r\n\r\n※ 詳細表示は先頭10件までです。";
        }
        MessageBoxW(nullptr, summary.c_str(), L"Becky AntiSpam - 再判定",
                    MB_OK | ((failed || lookup_incomplete) ? MB_ICONWARNING : MB_ICONINFORMATION));
    } catch (...) {
        if (!dqs_key.empty()) SecureZeroMemory(dqs_key.data(), dqs_key.size());
        operational_log("ERROR", "manual reclassification callback failed");
        MessageBoxW(nullptr, L"選択メールの再判定中にエラーが発生しました。",
                    L"Becky AntiSpam - 再判定", MB_OK | MB_ICONERROR);
    }
}

void CALLBACK menu_reclassify(HWND, LPARAM) {
    reclassify_selected_messages();
}

} // namespace


BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(instance);
        set_plugin_module_instance(instance);
    }
    return TRUE;
}

extern "C" {
int WINAPI BKC_OnStart() {
    try {
        std::lock_guard<std::mutex> lock(g_mutex);
        if (!g_pipeline) initialize_plugin();
    } catch (...) { OutputDebugStringA("BeckyAntiSpam: startup exception.\n"); }
    return 0;
}
int WINAPI BKC_OnExit() {
    stop_ai_worker();
    beckyas::shutdown_spamhaus_dns();
    try {
        std::lock_guard<std::mutex> lock(g_mutex);
        operational_log("INFO", "shutdown");
        g_pipeline.reset(); g_store.reset();
    } catch (...) {}
    return 0;
}
int WINAPI BKC_OnMenuInit(HWND, HMENU menu, int type) {
    // BKC_MENU_LISTVIEW (1) is the mail-list context menu.
    if (type != 1 || !menu) return 0;

    // BKC_OnMenuInit can be called before BKC_OnStart. Resolve this API here
    // as well, rather than relying on plugin initialization order.
    if (!g_becky_register_command) {
        const auto becky_module = GetModuleHandleW(nullptr);
        g_becky_register_command = becky_module
            ? reinterpret_cast<BeckyRegisterCommandFn>(
                GetProcAddress(becky_module, "BKA_RegisterCommand"))
            : nullptr;
    }
    if (!g_becky_register_command) return 0;

    const UINT ham_id = g_becky_register_command(
        "Train selected messages as Ham", type, menu_train_ham);
    const UINT spam_id = g_becky_register_command(
        "Train selected messages as Spam", type, menu_train_spam);
    const UINT evaluate_ham_id = g_becky_register_command(
        "Evaluate selected messages as Ham (without training)", type, menu_evaluate_ham);
    const UINT evaluate_spam_id = g_becky_register_command(
        "Evaluate selected messages as Spam (without training)", type, menu_evaluate_spam);
    const UINT evaluation_summary_id = g_becky_register_command(
        "Show evaluation summary", type, menu_show_evaluation_summary);
    const UINT reclassify_id = g_becky_register_command(
        "Reclassify selected messages", type, menu_reclassify);

    if (!ham_id && !spam_id && !evaluate_ham_id && !evaluate_spam_id &&
        !evaluation_summary_id && !reclassify_id) return 0;
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    if (reclassify_id) {
        AppendMenuW(menu, MF_STRING, static_cast<UINT_PTR>(reclassify_id), L"迷惑メールか再判定");
    }
    if (ham_id) {
        const std::wstring label = std::wstring(L"正常メールとして学習 (") +
            static_cast<wchar_t>(g_ham_key) + L")";
        AppendMenuW(menu, MF_STRING, static_cast<UINT_PTR>(ham_id), label.c_str());
    }
    if (spam_id) {
        const std::wstring label = std::wstring(L"迷惑メールとして学習 (") +
            static_cast<wchar_t>(g_spam_key) + L")";
        AppendMenuW(menu, MF_STRING, static_cast<UINT_PTR>(spam_id), label.c_str());
    }
    if (evaluate_ham_id) {
        AppendMenuW(menu, MF_STRING, static_cast<UINT_PTR>(evaluate_ham_id),
                    L"学習しないで評価：正常メール");
    }
    if (evaluate_spam_id) {
        AppendMenuW(menu, MF_STRING, static_cast<UINT_PTR>(evaluate_spam_id),
                    L"学習しないで評価：迷惑メール");
    }
    if (evaluation_summary_id) {
        AppendMenuW(menu, MF_STRING, static_cast<UINT_PTR>(evaluation_summary_id),
                    L"評価結果の集計を表示");
    }
    return 0;
}
int WINAPI BKC_OnPlugInSetup(HWND hwnd) {
    try {
        return show_plugin_setup(hwnd);
    } catch (...) {
        OutputDebugStringA("BeckyAntiSpam: settings dialog exception.\\n");
        return 0;
    }
}
int WINAPI BKC_OnPlugInInfo(PluginInfo* info) {
    if (!info) return 0;
    std::strncpy(info->name, "Becky AntiSpam", sizeof(info->name) - 1);
    std::strncpy(info->vendor, "noname2007jp", sizeof(info->vendor) - 1);
    std::strncpy(info->version, "0.1.0", sizeof(info->version) - 1);
    std::strncpy(info->description, "Local spam classification (audit mode)", sizeof(info->description) - 1);
    return 0;
}
int WINAPI BKC_OnBeforeFilter2(LPCSTR message, LPCSTR, int* action, char** parameter) {
    if (action) *action = -1; // ACTION_NOTHING
    if (parameter) *parameter = nullptr;
    if (!message || !action || !parameter) return 0;

    try {
        std::string source(message);
        // OnBeforeFilter2 receives the same SMTP-style terminator as OnRetrieve.
        constexpr char kSmtpTerminator[] = "\r\n.\r\n";
        if (source.size() >= sizeof(kSmtpTerminator) - 1 &&
            source.compare(source.size() - (sizeof(kSmtpTerminator) - 1),
                sizeof(kSmtpTerminator) - 1, kSmtpTerminator) == 0) {
            source.resize(source.size() - (sizeof(kSmtpTerminator) - 1));
        }
        if (source.empty() || source.size() > kMaxMessageBytes) return 0;

        std::unique_lock<std::mutex> lock(g_mutex);
        if (!g_pipeline && !initialize_plugin()) {
            operational_log("ERROR", "filter annotation skipped: pipeline unavailable");
            return 0;
        }
        if (!g_becky_alloc) {
            operational_log("ERROR", "filter annotation unavailable: BKA_Alloc not found");
            return 0;
        }

        beckyas::ParsedMail parsed;
        beckyas::Result result;
        std::string error;
        if (!g_pipeline->analyze(source, parsed, result, &error)) {
            operational_log("ERROR", "filter analysis failed: " + error);
            return 0;
        }
        const auto& model_snapshot = g_pipeline->model();
        const auto ham_samples_snapshot = model_snapshot.ham_samples();
        const auto spam_samples_snapshot = model_snapshot.spam_samples();

        const auto ini = g_data_dir / L"settings.ini";
        const int dbl_provider = GetPrivateProfileIntW(L"blacklist", L"provider", 0, ini.c_str());
        const bool dbl_enabled = GetPrivateProfileIntW(L"blacklist", L"domain_enabled", 0, ini.c_str()) != 0;
        const bool zen_shadow_enabled = GetPrivateProfileIntW(L"blacklist", L"ip_enabled", 0, ini.c_str()) != 0;
        const bool ai_shadow_enabled =
            GetPrivateProfileIntW(L"ai", L"shadow_enabled", 0, ini.c_str()) != 0;
        lock.unlock(); // Never hold the pipeline mutex while waiting for DNS or local AI.

        // Optional shadow evaluation: the AI result is diagnostic only and can
        // never alter the production verdict. No message content is logged.
        if (ai_shadow_enabled) {
            const bool worker_started = ensure_ai_worker();
            beckyas::ai::Client ai_client(std::chrono::milliseconds(1000));
            beckyas::ai::Classification ai_result;
            std::string ai_error;
            const bool ai_ok = worker_started && ai_client.classify(
                parsed.message.subject, parsed.message.body, ai_result, &ai_error);
            if (!worker_started) ai_error = "AI worker could not be started";
            const char* ai_status = ai_ok
                ? (ai_result.status == beckyas::ai::Status::Ok ? "ok" :
                   ai_result.status == beckyas::ai::Status::ModelNotReady ? "model_not_ready" :
                   ai_result.status == beckyas::ai::Status::InvalidRequest ? "invalid_request" :
                   "worker_error")
                : "unavailable";
            operational_log(ai_ok && (ai_result.status == beckyas::ai::Status::ModelNotReady ||
                                      ai_result.status == beckyas::ai::Status::Ok) ? "INFO" : "WARN",
                std::string("ai shadow status=") + ai_status +
                (ai_error.empty() ? "" : std::string(" detail=") + ai_error) +
                " production_verdict_unchanged=yes");
        }

        beckyas::SpamhausDblSummary dbl;
        if (dbl_enabled && (dbl_provider == 1 || dbl_provider == 2)) {
            const auto url_text = parsed.message.body + "\n" + parsed.message.html_source;
            const auto hosts = beckyas::extract_dbl_url_hosts(url_text, 20);
            if (!hosts.empty()) {
                auto key = dbl_provider == 2
                    ? read_spamhaus_dqs_key(ini) : std::string{};
                if (dbl_provider == 2 && key.empty()) {
                    dbl.lookup_errors = 1; // Missing/invalid DPAPI key: fail open.
                } else {
                    dbl = beckyas::check_spamhaus_dbl(hosts, dbl_provider, key, 1500);
                }
                if (!key.empty()) SecureZeroMemory(key.data(), key.size());
                if (dbl.force_spam) {
                    result.verdict = beckyas::Verdict::Spam;
                    result.findings.push_back({"spamhaus.dbl.force_spam", 0,
                        "Spamhaus DBLのブロック対象ドメインに一致"});
                }
                if (dbl.score > 0) {
                    result.score = (std::min)(100, result.score + dbl.score);
                    if (result.score >= 60) result.verdict = beckyas::Verdict::Spam;
                    else if (result.score >= 30 && result.verdict == beckyas::Verdict::Ham)
                        result.verdict = beckyas::Verdict::Review;
                    result.findings.push_back({"spamhaus.dbl.abused_legitimate",
                        dbl.score, "Spamhaus DBLの悪用された正規ドメインに一致"});
                }
            }
        }
        beckyas::SpamhausZenSummary zen;
        if (zen_shadow_enabled && (dbl_provider == 1 || dbl_provider == 2)) {
            const auto peer_ip = parsed.trusted_received_peer_ipv4;
            if (!peer_ip.empty()) {
                auto key = dbl_provider == 2
                    ? read_spamhaus_dqs_key(ini) : std::string{};
                if (dbl_provider == 2 && key.empty()) {
                    zen.lookup_error = true;
                } else {
                    zen = beckyas::check_spamhaus_zen(peer_ip, dbl_provider, key, 1200);
                }
                if (!key.empty()) SecureZeroMemory(key.data(), key.size());
            }
        }
        test_log("INFO", std::string("spamhaus-zen shadow listed=") +
            (zen.listed ? "yes" : "no") +
            " lookup_error=" + (zen.lookup_error ? "yes" : "no") +
            " trusted_peer_found=" +
            (!parsed.trusted_received_peer_ipv4.empty() ? "yes" : "no") +
            " production_verdict_unchanged=yes");

        lock.lock();


        test_log("INFO", std::string("spamhaus-dbl queried=") +
            std::to_string(dbl.queried) +
            " strict_hits=" + std::to_string(dbl.strict_hits) +
            " abused_legitimate_hits=" + std::to_string(dbl.abused_legit_hits) +
            " lookup_errors=" + std::to_string(dbl.lookup_errors) +
            " timeout=" + (dbl.timed_out ? "yes" : "no") +
            " score_added=" + std::to_string(dbl.score));

        // Detailed diagnostics intentionally contain classifier metadata only.
        // Never log sender, subject, headers, body, tokens, or raw message data.
        const char* verdict_name = result.verdict == beckyas::Verdict::Spam ? "Spam" :
            result.verdict == beckyas::Verdict::Review ? "Review" : "Ham";
        const auto bayes_percent = static_cast<int>(
            result.bayes_probability * 100.0 + 0.5);
        const auto parsed_url_count = diagnostic_url_count(
            parsed.message.subject + "\n" + parsed.message.headers + "\n" +
            parsed.message.body + "\n" + parsed.message.html_source);
        test_log("INFO", std::string("parse-metadata source_bytes=") +
            std::to_string(parsed.source_bytes) +
            " header_count=" + std::to_string(parsed.headers.size()) +
            " subject_bytes=" + std::to_string(parsed.message.subject.size()) +
            " classifier_header_bytes=" + std::to_string(parsed.message.headers.size()) +
            " body_bytes=" + std::to_string(parsed.message.body.size()) +
            " html_source_bytes=" + std::to_string(parsed.message.html_source.size()) +
            " url_count=" + std::to_string(parsed_url_count) +
            " mime_parts=" + std::to_string(parsed.mime_parts) +
            " attachments=" + std::to_string(parsed.attachments.size()) +
            " warnings=" + std::to_string(parsed.warnings.size()) +
            " body_truncated=" + std::string(parsed.body_truncated ? "yes" : "no"));
        for (const auto& warning : parsed.warnings) {
            test_log("WARN", std::string("parse-warning ") + warning);
        }
        test_log("INFO", std::string("brand-match rules_checked=") +
            std::to_string(result.brand_rules_checked) +
            " matched=" + (result.brand_rule_matched ? "yes" : "no") +
            " subject_match=" + (result.brand_subject_match ? "yes" : "no") +
            " display_match=" + (result.brand_display_match ? "yes" : "no") +
            " from_domain_present=" + (result.brand_from_domain_present ? "yes" : "no") +
            " from_allowed=" + (result.brand_from_allowed ? "yes" : "no") +
            " url_hosts_checked=" + std::to_string(result.brand_url_hosts_checked) +
            " url_domain_mismatch=" + (result.brand_url_domain_mismatch ? "yes" : "no"));
        test_log("INFO", std::string("classification verdict=") + verdict_name +
            " score=" + std::to_string(result.score) +
            " bayes_probability=" + std::to_string(bayes_percent) + "%" +
            " bayes_scoring_probability=" + std::to_string(static_cast<int>(
                result.bayes_scoring_probability * 100.0 + 0.5)) + "%" +
            " bayes_corr_probability=" + std::to_string(static_cast<int>(
                result.bayes_correlation.probability * 100.0 + 0.5)) + "%" +
            " bayes_corr_evidence_log_odds=" +
                std::to_string(result.bayes_correlation.evidence_log_odds) +
            " bayes_corr_features=" + std::to_string(result.bayes_correlation.features) +
            " bayes_corr_scale=" + std::to_string(result.bayes_correlation.adjustment_scale) +
            " ham_samples=" + std::to_string(ham_samples_snapshot) +
            " spam_samples=" + std::to_string(spam_samples_snapshot) +
            " findings=" + std::to_string(result.findings.size()));
        for (const auto& finding : result.findings) {
            test_log("INFO", std::string("finding rule=") + finding.rule +
                " score=" + (finding.score >= 0 ? "+" : "") +
                std::to_string(finding.score) +
                " reason=" + finding.reason);
        }

        const bool has_classification_header = std::any_of(
            parsed.headers.begin(), parsed.headers.end(),
            [](const beckyas::HeaderField& field) {
                std::string name = field.name;
                std::transform(name.begin(), name.end(), name.begin(),
                    [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                return name == kClassificationHeader;
            });
        if (has_classification_header) {
            operational_log("INFO", "filter annotation skipped: classification header already exists");
            return kFilterPass;
        }

        const char* label = result.verdict == beckyas::Verdict::Spam ? "Spam" :
            result.verdict == beckyas::Verdict::Review ? "Review" : "Ham";
        const std::string header = std::string("X-AntiSpam-Classification: ") + label;
        auto* callback_buffer = static_cast<char*>(g_becky_alloc(
            static_cast<DWORD>(header.size() + 1)));
        if (!callback_buffer) {
            operational_log("ERROR", "filter annotation failed: BKA_Alloc returned null");
            return 0;
        }
        std::memcpy(callback_buffer, header.c_str(), header.size() + 1);
        *action = kActionAddHeader;
        *parameter = callback_buffer;

        const char* verdict = result.verdict == beckyas::Verdict::Spam ? "spam" :
            result.verdict == beckyas::Verdict::Review ? "review" : "ham";
        operational_log("INFO", std::string("filter header requested verdict=") + verdict);
        return kFilterPass;
    } catch (...) {
        operational_log("ERROR", "unexpected exception in filter annotation callback");
        return 0;
    }
}

int WINAPI BKC_OnRetrieve(LPCSTR message, LPCSTR mail_id) {
    // The SDK calls this after a message has been retrieved and saved.
    // ACTION_ADDHEADER is the supported way to add incoming headers before
    // Becky! applies its normal filtering and saves the message. Do not
    // rewrite the stored source here: SetSource has no return value and the
    // previous post-retrieve rewrite was not verifiably persistent.
    if (!message || !mail_id || !*mail_id) {
        operational_log("WARN", "retrieve callback missing message or mail ID");
        return 0;
    }
    // Verify the field only in the RFC 5322 header block. A substring in
    // the message body must not be counted as a successful header insertion.
    const char* header_end = std::strstr(message, "\r\n\r\n");
    const char* marker = "X-AntiSpam-Classification:";
    const char* found = std::strstr(message, marker);
    const bool observed = header_end && found && found < header_end &&
        (found == message || (found >= message + 2 && found[-2] == '\r' && found[-1] == '\n'));
    operational_log(observed ? "INFO" : "WARN",
        std::string("retrieve callback classification header in header-block=") +
        (observed ? "yes" : "no"));
    return 0;
}

int WINAPI BKC_OnFinishRetrieve(int message_count) {
    operational_log("INFO", std::string("retrieve session finished messages=") +
        std::to_string(message_count));
    return 0;
}

int WINAPI BKC_OnKeyDispatch(HWND target, int key, int shift) {
    // Only unmodified configured keys in the mail-list window are accepted.
    if (shift != 0 || (key != g_ham_key && key != g_spam_key)) return 0;
    if (!g_becky_get_windows) {
        const auto becky_module = GetModuleHandleW(nullptr);
        g_becky_get_windows = becky_module
            ? reinterpret_cast<BeckyGetWindowHandlesFn>(
                GetProcAddress(becky_module, "BKA_GetWindowHandles"))
            : nullptr;
    }
    if (!g_becky_get_windows) return 0;

    HWND main_window = nullptr, tree_window = nullptr;
    HWND list_window = nullptr, view_window = nullptr;
    if (!g_becky_get_windows(&main_window, &tree_window, &list_window, &view_window) ||
        !list_window) return 0;

    HWND focus = GetFocus();
    const bool list_has_focus = focus &&
        (focus == list_window || IsChild(list_window, focus));
    if (!(target == list_window || list_has_focus)) return 0;

    // Train the selected messages using the configured Ham/Spam shortcut.
    // Restrict handling to the mail list so typing in the preview/editor is untouched.
    train_selected_messages(key == g_spam_key, "keyboard");
    return 1; // Suppress the host's subsequent command for this key.
}

int WINAPI BKC_OnOpenMail(LPCSTR) {
    return 0;
}

int WINAPI BKC_OnEveryMinute() {
    return 0;
}
}
