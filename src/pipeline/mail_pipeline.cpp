#include "mail_pipeline.hpp"

#include "sha256.hpp"
#include "spamhaus_dbl.hpp"

#include <algorithm>
#include <cctype>

namespace beckyas {
namespace {
std::string lower_ascii(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
std::string auth_value(const std::string& header, const char* key) {
    const auto lower = lower_ascii(header);
    const std::string needle = std::string(key) + "=";
    auto pos = lower.find(needle);
    if (pos == std::string::npos) return {};
    pos += needle.size();
    auto end = lower.find_first_of("; \t\r\n", pos);
    return lower.substr(pos, end == std::string::npos ? end : end - pos);
}
std::string from_address(const std::string& from) {
    const auto left = from.find('<');
    const auto right = left == std::string::npos ? std::string::npos : from.find('>', left + 1);
    std::string address = left != std::string::npos && right != std::string::npos
        ? from.substr(left + 1, right - left - 1) : from;
    const auto first = address.find_first_not_of(" \t");
    const auto last = address.find_last_not_of(" \t");
    if (first == std::string::npos) return {};
    address = address.substr(first, last - first + 1);
    return lower_ascii(address);
}
std::string sender_domain(const std::string& address) {
    const auto at = address.rfind('@');
    return at == std::string::npos ? std::string{} : address.substr(at + 1);
}
bool domain_or_subdomain(const std::string& host, const std::string& domain) {
    return host == domain || (host.size() > domain.size() &&
        host.compare(host.size() - domain.size(), domain.size(), domain) == 0 &&
        host[host.size() - domain.size() - 1] == '.');
}
bool trusted_authserv(const std::string& header, const std::string& configured) {
    if (configured.empty()) return false;
    const auto semicolon = header.find(';');
    const auto authserv = lower_ascii(header.substr(0, semicolon));
    return authserv == lower_ascii(configured);
}
} // namespace

MailPipeline::MailPipeline(SqliteStore& store, Settings settings, ParseLimits limits)
    : store_(store), parser_(limits), settings_(settings), filter_(settings) {}

bool MailPipeline::initialize(std::string* error) {
    if (!store_.is_open() && !store_.open(error)) return false;
    if (!store_.load_model(model_, error)) return false;
    initialized_ = true;
    return true;
}

bool MailPipeline::analyze(const std::string& raw_message,
                           ParsedMail& parsed,
                           Result& result,
                           std::string* error) {
    if (!initialized_ && !initialize(error)) return false;
    if (!parser_.parse(raw_message, parsed, error)) return false;
    if (settings_.enable_header_analysis) {
        for (const auto& auth : parsed.authentication_results) {
            if (!trusted_authserv(auth, settings_.trusted_authserv_id)) continue;
            parsed.message.trusted_authentication_results = true;
            parsed.message.trusted_return_path = settings_.enable_identity_analysis;
            if (settings_.enable_authentication_rules) {
                if (settings_.enable_spf_check)
                    parsed.message.spf_result = auth_value(auth, "spf");
                if (settings_.enable_dkim_check)
                    parsed.message.dkim_result = auth_value(auth, "dkim");
                if (settings_.enable_dmarc_check)
                    parsed.message.dmarc_result = auth_value(auth, "dmarc");
            }
            break;
        }
    }
    parsed.trusted_received_peer_ipv4 =
        (settings_.enable_header_analysis && settings_.enable_received_analysis)
        ? extract_trusted_received_ipv4(parsed.headers, settings_.trusted_received_by_host)
        : std::string{};
    result = filter_.classify(parsed.message, &model_);
    if (settings_.enable_local_lists) {
        const auto address = from_address(parsed.message.from);
        const auto from_domain = sender_domain(address);
        bool matched = false;
        std::string list_error;
        for (const auto type : {LocalListType::BlockedSender, LocalListType::BlockedDomain,
                                LocalListType::MaliciousUrlDomain}) {
            if (type == LocalListType::BlockedSender && !address.empty()) {
                if (!store_.has_local_list_entry(type, address, matched, &list_error)) return false;
                if (matched) result.findings.push_back({"local.blocked_sender", 100, "ローカル迷惑差出人リストに一致"});
            } else if (type == LocalListType::BlockedDomain && !from_domain.empty()) {
                if (!store_.has_local_list_entry(type, from_domain, matched, &list_error)) return false;
                if (matched) result.findings.push_back({"local.blocked_domain", 100, "ローカル迷惑ドメインリストに一致"});
            } else if (type == LocalListType::MaliciousUrlDomain) {
                for (const auto& host : extract_dbl_url_hosts(parsed.message.body + "\n" + parsed.message.html_source)) {
                    std::vector<LocalListEntry> entries;
                    if (!store_.get_local_list_entries(entries, &list_error)) return false;
                    for (const auto& entry : entries) {
                        if (entry.type == type && domain_or_subdomain(host, entry.value)) {
                            result.findings.push_back({"local.malicious_url_domain", 100, "ローカル悪性URLドメインリストに一致"});
                            break;
                        }
                    }
                    if (!result.findings.empty() && result.findings.back().rule == "local.malicious_url_domain") break;
                }
            }
        }
        for (const auto type : {LocalListType::TrustedSender, LocalListType::TrustedDomain}) {
            if (type == LocalListType::TrustedSender && !address.empty()) {
                if (!store_.has_local_list_entry(type, address, matched, &list_error)) return false;
            } else if (type == LocalListType::TrustedDomain && !from_domain.empty()) {
                if (!store_.has_local_list_entry(type, from_domain, matched, &list_error)) return false;
            } else matched = false;
            if (matched) result.findings.push_back({"local.trusted_entry", -10, "ローカル安心リストに一致"});
        }
        for (const auto& finding : result.findings) {
            if (finding.rule.rfind("local.", 0) == 0) result.score += finding.score;
        }
        result.score = std::clamp(result.score, 0, 100);
        if (std::any_of(result.findings.begin(), result.findings.end(), [](const Finding& f) {
            return f.rule == "local.blocked_sender" || f.rule == "local.blocked_domain" ||
                   f.rule == "local.malicious_url_domain";
        })) result.verdict = Verdict::Spam;
        else if (result.score >= settings_.spam_threshold) result.verdict = Verdict::Spam;
        else if (result.score >= settings_.review_threshold) result.verdict = Verdict::Review;
        else result.verdict = Verdict::Ham;
    }
    if (settings_.enable_header_analysis && settings_.enable_received_analysis) {
        const auto received_count = static_cast<std::size_t>(std::count_if(
            parsed.headers.begin(), parsed.headers.end(),
            [](const HeaderField& h) { return h.name == "received"; }));
        if (received_count > 0) {
            result.findings.push_back({"header.received_present",
                0, "Received経路ヘッダーを解析対象として確認"});
        }
    }
    return true;
}

TrainStatus MailPipeline::train(const std::string& raw_message,
                                bool spam,
                                ParsedMail* parsed,
                                std::string* error) {
    if (!initialized_ && !initialize(error)) return TrainStatus::Error;

    ParsedMail local;
    ParsedMail& output = parsed ? *parsed : local;
    if (!parser_.parse(raw_message, output, error)) return TrainStatus::Error;

    const auto hash = sha256_hex(raw_message);
    const auto status = store_.train_once(hash, classifier_text(output.message), spam, error);
    if (status == TrainStatus::Trained || status == TrainStatus::Reclassified) {
        if (!store_.load_model(model_, error)) return TrainStatus::Error;
    }
    return status;
}

} // namespace beckyas
