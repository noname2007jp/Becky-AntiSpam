#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windns.h>

#include "spamhaus_dns.hpp"
#include "sha256.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>

namespace beckyas {
namespace {
using Clock = std::chrono::steady_clock;
struct CachedAnswer {
    DblPolicyResult policy;
    Clock::time_point expires;
};
std::mutex g_cache_mutex;
std::unordered_map<std::string, CachedAnswer> g_cache;
std::atomic<unsigned int> g_active_workers{0};
std::mutex g_lifecycle_mutex;
std::mutex g_worker_wait_mutex;
std::condition_variable g_workers_cv;
bool g_shutting_down = false;
constexpr unsigned int kMaxWorkers = 4;
constexpr std::size_t kMaxCacheEntries = 512;

struct DnsQueryContext {
    HANDLE completed = nullptr;
    DblPolicyResult answer{DblDisposition::Error, 0};
    bool zen = false;
};

DblPolicyResult classify_dns_response(DNS_STATUS status, PDNS_RECORD records, bool zen = false) {
    if (status == DNS_ERROR_RCODE_NAME_ERROR || status == DNS_INFO_NO_RECORDS)
        return {DblDisposition::NotListed, 0};
    if (status != ERROR_SUCCESS) return {DblDisposition::Error, 0};

    DblPolicyResult answer{DblDisposition::NotListed, 0};
    for (auto* record = records; record; record = record->pNext) {
        if (record->wType != DNS_TYPE_A) continue;
        const auto address = record->Data.A.IpAddress;
        const auto* octets = reinterpret_cast<const unsigned char*>(&address);
        const std::string ipv4 = std::to_string(octets[0]) + "." +
            std::to_string(octets[1]) + "." + std::to_string(octets[2]) + "." +
            std::to_string(octets[3]);
        const auto policy = zen
            ? (is_spamhaus_zen_listing_answer(ipv4)
                ? DblPolicyResult{DblDisposition::AddScore, 1}
                : DblPolicyResult{DblDisposition::Error, 0})
            : classify_spamhaus_dbl_answer(ipv4);
        if (policy.disposition == DblDisposition::ForceSpam) {
            answer = policy;
            break;
        }
        if (policy.disposition == DblDisposition::AddScore) answer = policy;
        else if (policy.disposition == DblDisposition::Error &&
                 answer.disposition == DblDisposition::NotListed)
            answer = policy;
    }
    return answer;
}

VOID WINAPI dns_query_complete(PVOID context, PDNS_QUERY_RESULT results) {
    auto* query = static_cast<DnsQueryContext*>(context);
    if (!query) return;

    // A completion callback must always release the waiter, including an
    // unexpected null result pointer. The query context and event remain
    // alive until this callback runs, even after the caller requested cancel.
    if (!results) {
        query->answer = {DblDisposition::Error, 0};
    } else {
        query->answer = classify_dns_response(
            results->QueryStatus, results->pQueryRecords, query->zen);
        if (results->pQueryRecords) {
            DnsRecordListFree(results->pQueryRecords, DnsFreeRecordList);
            results->pQueryRecords = nullptr;
        }
    }
    SetEvent(query->completed);
}

DblPolicyResult query_dns(const std::string& query_name, unsigned int timeout_ms, bool zen = false) {
    const int wide_length = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
        query_name.c_str(), -1, nullptr, 0);
    if (wide_length <= 0) return {DblDisposition::Error, 0};
    std::wstring wide_name(static_cast<std::size_t>(wide_length), L'\0');
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, query_name.c_str(),
        -1, wide_name.data(), wide_length))
        return {DblDisposition::Error, 0};

    DnsQueryContext query_context;
    query_context.zen = zen;
    query_context.completed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!query_context.completed) return {DblDisposition::Error, 0};

    DNS_QUERY_REQUEST request{};
    request.Version = DNS_QUERY_REQUEST_VERSION1;
    request.QueryName = wide_name.c_str();
    request.QueryType = DNS_TYPE_A;
    request.QueryOptions = DNS_QUERY_STANDARD | DNS_QUERY_TREAT_AS_FQDN;
    request.pQueryCompletionCallback = dns_query_complete;
    request.pQueryContext = &query_context;

    DNS_QUERY_RESULT results{};
    results.Version = DNS_QUERY_RESULTS_VERSION1;
    DNS_QUERY_CANCEL cancel{};
    DNS_STATUS status = DnsQueryEx(&request, &results, &cancel);

    if (status == DNS_REQUEST_PENDING) {
        const DWORD wait_status = WaitForSingleObject(query_context.completed, timeout_ms);
        if (wait_status == WAIT_TIMEOUT || wait_status == WAIT_FAILED) {
            // Cancellation is asynchronous: keep request/result/cancel storage
            // alive until the completion callback has run.
            DnsCancelQuery(&cancel);
            WaitForSingleObject(query_context.completed, INFINITE);
            CloseHandle(query_context.completed);
            return {DblDisposition::Error, 0};
        }
        if (wait_status != WAIT_OBJECT_0) {
            DnsCancelQuery(&cancel);
            WaitForSingleObject(query_context.completed, INFINITE);
            CloseHandle(query_context.completed);
            return {DblDisposition::Error, 0};
        }
        CloseHandle(query_context.completed);
        return query_context.answer;
    }

    const auto answer = classify_dns_response(status, results.pQueryRecords, zen);
    if (results.pQueryRecords)
        DnsRecordListFree(results.pQueryRecords, DnsFreeRecordList);
    CloseHandle(query_context.completed);
    return answer;
}

bool cached_answer(const std::string& cache_key, DblPolicyResult& answer) {
    std::lock_guard<std::mutex> lock(g_cache_mutex);
    const auto it = g_cache.find(cache_key);
    if (it == g_cache.end()) return false;
    if (it->second.expires <= Clock::now()) {
        g_cache.erase(it);
        return false;
    }
    answer = it->second.policy;
    return true;
}
void cache_answer(const std::string& cache_key, const DblPolicyResult& answer) {
    const auto ttl = answer.disposition == DblDisposition::ForceSpam ||
                     answer.disposition == DblDisposition::AddScore
        ? std::chrono::minutes(30)
        : answer.disposition == DblDisposition::NotListed
            ? std::chrono::minutes(10) : std::chrono::seconds(30);
    std::lock_guard<std::mutex> lock(g_cache_mutex);
    if (g_cache.size() >= kMaxCacheEntries && g_cache.find(cache_key) == g_cache.end())
        g_cache.erase(g_cache.begin());
    g_cache[cache_key] = {answer, Clock::now() + ttl};
}
void worker_finished() {
    {
        std::lock_guard<std::mutex> lock(g_worker_wait_mutex);
        g_active_workers.fetch_sub(1);
    }
    g_workers_cv.notify_all();
}
} // namespace

void shutdown_spamhaus_dns() {
    {
        std::lock_guard<std::mutex> lifecycle(g_lifecycle_mutex);
        g_shutting_down = true;
    }
    std::unique_lock<std::mutex> wait_lock(g_worker_wait_mutex);
    g_workers_cv.wait(wait_lock, [] { return g_active_workers.load() == 0; });
}

SpamhausDblSummary check_spamhaus_dbl(
    const std::vector<std::string>& hosts, int provider,
    const std::string& dqs_key, unsigned int timeout_ms) {
    SpamhausDblSummary summary;
    if ((provider != 1 && provider != 2) || (provider == 2 && dqs_key.empty())) return summary;

    struct Pending {
        std::future<DblPolicyResult> future;
    };
    // One shared deadline covers every URL host in this message. Process hosts
    // in bounded batches so messages with more than four links are not silently
    // truncated, while keeping resolver concurrency capped at four.
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    std::size_t next_host = 0;
    bool stop_lookups = false;

    while (next_host < hosts.size() && !stop_lookups) {
        std::vector<Pending> pending;
        pending.reserve(kMaxWorkers);

        while (next_host < hosts.size() && pending.size() < kMaxWorkers) {
            if (Clock::now() >= deadline) {
                stop_lookups = true;
                break;
            }
            const auto query = make_spamhaus_dbl_query(hosts[next_host++], provider, dqs_key);
            if (query.empty()) continue;
            const auto cache_key = sha256_hex(query);
            DblPolicyResult cached;
            if (cached_answer(cache_key, cached)) {
                ++summary.queried;
                if (cached.disposition == DblDisposition::ForceSpam) ++summary.strict_hits;
                else if (cached.disposition == DblDisposition::AddScore) ++summary.abused_legit_hits;
                else if (cached.disposition == DblDisposition::Error) ++summary.lookup_errors;
                continue;
            }

            unsigned int active = 0;
            {
                std::lock_guard<std::mutex> lifecycle(g_lifecycle_mutex);
                if (g_shutting_down) {
                    ++summary.lookup_errors;
                    continue;
                }
                active = g_active_workers.load();
                while (active < kMaxWorkers &&
                       !g_active_workers.compare_exchange_weak(active, active + 1)) {}
            }
            if (active >= kMaxWorkers) {
                ++summary.lookup_errors;
                continue;
            }

            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - Clock::now()).count();
            if (remaining <= 0) {
                worker_finished();
                stop_lookups = true;
                break;
            }
            const auto query_timeout = static_cast<unsigned int>(
                std::min<long long>(remaining, 0xffffffffLL));

            std::future<DblPolicyResult> future;
            try {
                auto promise = std::make_shared<std::promise<DblPolicyResult>>();
                future = promise->get_future();
                std::thread([promise, query, cache_key, query_timeout] {
                    DblPolicyResult result;
                    try { result = query_dns(query, query_timeout); }
                    catch (...) { result = {DblDisposition::Error, 0}; }
                    try { cache_answer(cache_key, result); } catch (...) {}
                    try { promise->set_value(result); } catch (...) {}
                    worker_finished();
                }).detach();
            } catch (...) {
                worker_finished();
                ++summary.lookup_errors;
                continue;
            }
            pending.push_back({std::move(future)});
            ++summary.queried;
        }

        for (auto& item : pending) {
            if (item.future.wait_until(deadline) != std::future_status::ready) {
                summary.timed_out = true;
                ++summary.lookup_errors;
                stop_lookups = true;
                continue;
            }
            const auto answer = item.future.get();
            if (answer.disposition == DblDisposition::ForceSpam) ++summary.strict_hits;
            else if (answer.disposition == DblDisposition::AddScore) ++summary.abused_legit_hits;
            else if (answer.disposition == DblDisposition::Error) ++summary.lookup_errors;
        }
    }

    // Count remaining syntactically unprocessed hosts as skipped lookups. The
    // caller can distinguish a clean negative response from incomplete coverage.
    if (next_host < hosts.size()) {
        summary.timed_out = true;
        summary.lookup_errors += hosts.size() - next_host;
    }

    summary.force_spam = summary.strict_hits > 0;
    summary.score = static_cast<int>(std::min<std::size_t>(summary.abused_legit_hits, 2)) * 20;
    return summary;
}


SpamhausZenSummary check_spamhaus_zen(
    const std::string& public_ipv4, int provider,
    const std::string& dqs_key, unsigned int timeout_ms) {
    SpamhausZenSummary summary;
    const auto query = make_spamhaus_zen_query(public_ipv4, provider, dqs_key);
    if (query.empty()) return summary;
    const auto cache_key = sha256_hex(query);
    DblPolicyResult answer;
    if (!cached_answer(cache_key, answer)) {
        unsigned int active = 0;
        {
            std::lock_guard<std::mutex> lifecycle(g_lifecycle_mutex);
            if (g_shutting_down) {
                summary.lookup_error = true;
                return summary;
            }
            active = g_active_workers.load();
            while (active < kMaxWorkers &&
                   !g_active_workers.compare_exchange_weak(active, active + 1)) {}
        }
        if (active >= kMaxWorkers) {
            summary.lookup_error = true;
            return summary;
        }
        try {
            answer = query_dns(query, timeout_ms, true);
        } catch (...) {
            answer = {DblDisposition::Error, 0};
        }
        worker_finished();
        try { cache_answer(cache_key, answer); } catch (...) {}
    }
    summary.listed = answer.disposition == DblDisposition::AddScore;
    summary.lookup_error = answer.disposition == DblDisposition::Error;
    return summary;
}

} // namespace beckyas
