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

DblPolicyResult query_dns(const std::string& query_name) {
    PDNS_RECORD records = nullptr;
    const DNS_STATUS status = DnsQuery_A(query_name.c_str(), DNS_TYPE_A,
        DNS_QUERY_STANDARD | DNS_QUERY_TREAT_AS_FQDN, nullptr, &records, nullptr);
    if (status == DNS_ERROR_RCODE_NAME_ERROR || status == DNS_INFO_NO_RECORDS) {
        if (records) DnsRecordListFree(records, DnsFreeRecordList);
        return {DblDisposition::NotListed, 0};
    }
    if (status != ERROR_SUCCESS) {
        if (records) DnsRecordListFree(records, DnsFreeRecordList);
        return {DblDisposition::Error, 0};
    }

    DblPolicyResult answer{DblDisposition::NotListed, 0};
    for (auto* record = records; record; record = record->pNext) {
        if (record->wType != DNS_TYPE_A) continue;
        const auto address = record->Data.A.IpAddress;
        const auto* octets = reinterpret_cast<const unsigned char*>(&address);
        const std::string ipv4 = std::to_string(octets[0]) + "." +
            std::to_string(octets[1]) + "." + std::to_string(octets[2]) + "." +
            std::to_string(octets[3]);
        const auto policy = classify_spamhaus_dbl_answer(ipv4);
        if (policy.disposition == DblDisposition::ForceSpam) {
            answer = policy;
            break;
        }
        if (policy.disposition == DblDisposition::AddScore) answer = policy;
        else if (policy.disposition == DblDisposition::Error &&
                 answer.disposition == DblDisposition::NotListed)
            answer = policy;
    }
    if (records) DnsRecordListFree(records, DnsFreeRecordList);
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
    std::vector<Pending> pending;
    const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
    const auto count = std::min<std::size_t>(hosts.size(), kMaxWorkers);

    for (std::size_t i = 0; i < count; ++i) {
        const auto query = make_spamhaus_dbl_query(hosts[i], provider, dqs_key);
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

        std::future<DblPolicyResult> future;
        try {
            auto promise = std::make_shared<std::promise<DblPolicyResult>>();
            future = promise->get_future();
            std::thread([promise, query, cache_key] {
                DblPolicyResult result;
                try { result = query_dns(query); }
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
            continue; // Worker remains bounded and is drained by shutdown_spamhaus_dns().
        }
        const auto answer = item.future.get();
        if (answer.disposition == DblDisposition::ForceSpam) ++summary.strict_hits;
        else if (answer.disposition == DblDisposition::AddScore) ++summary.abused_legit_hits;
        else if (answer.disposition == DblDisposition::Error) ++summary.lookup_errors;
    }

    summary.force_spam = summary.strict_hits > 0;
    summary.score = static_cast<int>(std::min<std::size_t>(summary.abused_legit_hits, 2)) * 20;
    return summary;
}

} // namespace beckyas
