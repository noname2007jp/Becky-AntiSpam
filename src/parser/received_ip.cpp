#include "received_ip.hpp"

#include <algorithm>
#include <cctype>
#include <regex>

namespace beckyas {
namespace {
std::string lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
std::string trim(std::string value) {
    const auto first = value.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return {};
    return value.substr(first, value.find_last_not_of(" \t\r\n") - first + 1);
}
bool public_ipv4(const std::string& ip) {
    static const std::regex pattern(R"(^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$)");
    std::smatch m;
    if (!std::regex_match(ip, m, pattern)) return false;
    int a=0,b=0,c=0,d=0;
    try { a=std::stoi(m[1]); b=std::stoi(m[2]); c=std::stoi(m[3]); d=std::stoi(m[4]); }
    catch (...) { return false; }
    if (a>255||b>255||c>255||d>255) return false;
    if (a==0||a==10||a==127||a>=224) return false;
    if (a==100 && b>=64 && b<=127) return false;
    if (a==169 && b==254) return false;
    if (a==172 && b>=16 && b<=31) return false;
    if (a==192 && (b==168 || (b==0 && c==0) || (b==0 && c==2))) return false;
    if (a==198 && (b==18 || b==19 || (b==51 && c==100))) return false;
    if (a==203 && b==0 && c==113) return false;
    return true;
}
} // namespace

std::string extract_trusted_received_ipv4(
    const std::vector<HeaderField>& headers, const std::string& trusted_by_host) {
    auto trusted = lower_ascii(trim(trusted_by_host));
    while (!trusted.empty() && trusted.back() == '.') trusted.pop_back();
    if (trusted.empty() || trusted.size() > 253) return {};
    static const std::regex by_re(R"((?:^|[;\s])by\s+([a-z0-9.-]+))", std::regex::icase);
    static const std::regex ip_re(R"(\[([0-9]{1,3}(?:\.[0-9]{1,3}){3})\])");
    for (const auto& field : headers) {
        if (field.name != "received") continue;
        std::smatch by_match;
        const auto value = lower_ascii(field.value);
        if (!std::regex_search(value, by_match, by_re)) continue;
        auto observed_by = by_match[1].str();
        while (!observed_by.empty() && observed_by.back() == '.') observed_by.pop_back();
        if (observed_by != trusted) continue;
        // Only the bracketed peer address on this exact trusted hop is used.
        std::smatch ip_match;
        if (!std::regex_search(field.value, ip_match, ip_re)) return {};
        const auto ip = ip_match[1].str();
        return public_ipv4(ip) ? ip : std::string{};
    }
    return {};
}

} // namespace beckyas
