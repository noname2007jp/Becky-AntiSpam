#pragma once

#include "spamhaus_dbl.hpp"

#include <cstddef>
#include <string>
#include <vector>

namespace beckyas {

struct SpamhausDblSummary {
    std::size_t queried = 0;
    std::size_t strict_hits = 0;
    std::size_t abused_legit_hits = 0;
    std::size_t lookup_errors = 0;
    bool timed_out = false;
    bool force_spam = false;
    int score = 0;
};

// Windows DNS API implementation. Lookups are concurrent, bounded, cached,
// and fail open on resolver errors/timeouts. Pending DNS requests are cancelled
// at the per-query deadline and their completion callbacks are drained safely.
// All supplied unique hosts are processed in batches of four within one shared deadline.
// Wait for outstanding resolver workers before the DLL is unloaded.
void shutdown_spamhaus_dns();

SpamhausDblSummary check_spamhaus_dbl(
    const std::vector<std::string>& hosts,
    int provider,
    const std::string& dqs_key,
    unsigned int timeout_ms = 1500);

struct SpamhausZenSummary {
    bool listed = false;
    bool lookup_error = false;
};

// Shadow-only lookup. Positive responses never change the mail verdict or score.
SpamhausZenSummary check_spamhaus_zen(
    const std::string& public_ipv4, int provider,
    const std::string& dqs_key, unsigned int timeout_ms = 1200);

} // namespace beckyas
