#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace beckyas {

enum class DblDisposition {
    NotListed,
    ForceSpam,
    AddScore,
    Error
};

struct DblPolicyResult {
    DblDisposition disposition = DblDisposition::Error;
    int score = 0;
};

// Maps only documented DBL A-record answers. DNS errors and all other
// 127/8 responses are deliberately not treated as a listing.
DblPolicyResult classify_spamhaus_dbl_answer(const std::string& ipv4) noexcept;

// Extracts HTTP(S) and www URL hosts from text or raw HTML (including hrefs).
// The returned hosts are lowercase, de-duplicated, and bounded.
std::vector<std::string> extract_dbl_url_hosts(
    const std::string& text, std::size_t max_hosts = 20);

// Builds the DBL query name for the selected Spamhaus service.
// provider 1 = public mirror; provider 2 = DQS.
std::string make_spamhaus_dbl_query(
    const std::string& hostname, int provider, const std::string& dqs_key);

// Recognizes only documented positive Spamhaus ZEN A-record answers.
bool is_spamhaus_zen_listing_answer(const std::string& ipv4) noexcept;

// Builds a Spamhaus ZEN query for a public IPv4 address (provider 1 = public,
// provider 2 = DQS). Invalid/private addresses are rejected.
std::string make_spamhaus_zen_query(
    const std::string& ipv4, int provider, const std::string& dqs_key);

} // namespace beckyas
