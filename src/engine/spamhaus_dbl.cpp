#include "spamhaus_dbl.hpp"

#include <algorithm>
#include <cctype>
#include <regex>
#include <unordered_set>

namespace beckyas {
namespace {
std::string lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
bool valid_hostname(const std::string& host) {
    if (host.empty() || host.size() > 253 || host.front() == '.' || host.back() == '.') return false;
    if (host.find(':') != std::string::npos) return false; // IPv6 literal / port
    bool numeric_dots = true;
    for (unsigned char c : host) {
        if (!(std::isdigit(c) || c == '.')) numeric_dots = false;
        if (!(std::isalnum(c) || c == '-' || c == '.')) return false;
    }
    if (numeric_dots) return false; // Exclude IPv4 literals.
    std::size_t start = 0;
    while (start < host.size()) {
        const auto end = host.find('.', start);
        const auto label = host.substr(start, end == std::string::npos ? end : end - start);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return host.find('.') != std::string::npos;
}
} // namespace

DblPolicyResult classify_spamhaus_dbl_answer(const std::string& ipv4) noexcept {
    if (ipv4 == "127.0.1.2" || ipv4 == "127.0.1.4" ||
        ipv4 == "127.0.1.5" || ipv4 == "127.0.1.6")
        return {DblDisposition::ForceSpam, 0};
    if (ipv4 == "127.0.1.102" || ipv4 == "127.0.1.103" ||
        ipv4 == "127.0.1.104" || ipv4 == "127.0.1.105" ||
        ipv4 == "127.0.1.106")
        return {DblDisposition::AddScore, 20};
    return {DblDisposition::Error, 0};
}

std::vector<std::string> extract_dbl_url_hosts(const std::string& text, std::size_t max_hosts) {
    static const std::regex url(R"((?:https?://|www\.)([^\s/<>\"'?#\)\]]+))", std::regex::icase);
    std::vector<std::string> hosts;
    if (max_hosts == 0) return hosts;
    std::unordered_set<std::string> seen;
    for (std::sregex_iterator it(text.begin(), text.end(), url), end; it != end; ++it) {
        auto host = lower_ascii((*it)[1].str());
        while (!host.empty() && (host.back() == '.' || host.back() == ',' ||
               host.back() == ';' || host.back() == ':' || host.back() == '!' ||
               host.back() == '?')) host.pop_back();
        const auto at = host.rfind('@');
        if (at != std::string::npos) host.erase(0, at + 1);
        const auto colon = host.find(':');
        if (colon != std::string::npos) host.resize(colon);
        if (!valid_hostname(host) || seen.find(host) != seen.end()) continue;
        seen.insert(host);
        hosts.push_back(std::move(host));
        if (hosts.size() >= max_hosts) break;
    }
    return hosts;
}

std::string make_spamhaus_dbl_query(
    const std::string& hostname, int provider, const std::string& dqs_key) {
    auto host = lower_ascii(hostname);
    if (!valid_hostname(host)) return {};
    if (provider == 1) return host + ".dbl.spamhaus.org";
    if (provider == 2 && !dqs_key.empty() && dqs_key.size() <= 128 &&
        std::all_of(dqs_key.begin(), dqs_key.end(), [](unsigned char c) {
            return std::isalnum(c) || c == '-';
        }))
        return host + "." + dqs_key + ".dbl.dq.spamhaus.net";
    return {};
}



bool is_spamhaus_zen_listing_answer(const std::string& ipv4) noexcept {
    return ipv4 == "127.0.0.2" || ipv4 == "127.0.0.3" ||
        ipv4 == "127.0.0.4" || ipv4 == "127.0.0.9" ||
        ipv4 == "127.0.0.10" || ipv4 == "127.0.0.11";
}

std::string make_spamhaus_zen_query(
    const std::string& ipv4, int provider, const std::string& dqs_key) {
    static const std::regex ip_pattern(
        R"(^([0-9]{1,3})[.]([0-9]{1,3})[.]([0-9]{1,3})[.]([0-9]{1,3})$)");
    std::smatch m;
    if (!std::regex_match(ipv4, m, ip_pattern)) return {};
    int octets[4]{};
    try {
        for (int i=0;i<4;++i) octets[i]=std::stoi(m[i+1]);
    } catch (...) { return {}; }
    for (int octet : octets) if (octet < 0 || octet > 255) return {};
    const int a=octets[0], b=octets[1], c=octets[2];
    if (a==0||a==10||a==127||a>=224 || (a==100&&b>=64&&b<=127) ||
        (a==169&&b==254) || (a==172&&b>=16&&b<=31) ||
        (a==192&&(b==168||(b==0&&(c==0||c==2)))) ||
        (a==198&&(b==18||b==19||(b==51&&c==100))) ||
        (a==203&&b==0&&c==113)) return {};
    const std::string reversed = std::to_string(octets[3]) + "." +
        std::to_string(octets[2]) + "." + std::to_string(octets[1]) + "." +
        std::to_string(octets[0]);
    if (provider == 1) return reversed + ".zen.spamhaus.org";
    if (provider == 2 && !dqs_key.empty() && dqs_key.size() <= 128 &&
        std::all_of(dqs_key.begin(), dqs_key.end(), [](unsigned char ch) {
            return std::isalnum(ch) || ch == '-';
        }))
        return reversed + "." + dqs_key + ".zen.dq.spamhaus.net";
    return {};
}

} // namespace beckyas
