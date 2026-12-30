#pragma once

#include <cstddef>
#include <string>
#include <unordered_map>
#include <vector>

namespace beckyas {

struct Message {
    std::string from;
    std::string return_path;
    std::string reply_to;
    std::string subject;
    std::string headers;
    std::string body;
    // Raw HTML is retained only in memory for URL extraction; never tokenized or persisted.
    std::string html_source;
    std::string spf_result;
    std::string dkim_result;
    std::string dmarc_result;
    bool trusted_return_path = false;
    bool trusted_authentication_results = false;
};

struct BrandRule {
    std::vector<std::string> aliases;
    std::vector<std::string> allowed_domains;
};

struct Settings {
    int spam_threshold = 60;
    int review_threshold = 30;
    int bayes_max_score = 40;
    // Optional per-rule score overrides. Missing entries use recommended defaults.
    std::unordered_map<std::string, int> score_weights;
    bool enable_authentication_rules = true;
    bool enable_url_rules = true;
    bool enable_local_lists = true;
    bool enable_header_analysis = true;
    bool enable_spf_check = true;
    bool enable_dkim_check = true;
    bool enable_dmarc_check = true;
    bool enable_received_analysis = true;
    bool enable_identity_analysis = true;
    std::string trusted_authserv_id;
    // Exact by hostname on the trusted receiving MTA's Received header.
    std::string trusted_received_by_host;
    std::vector<BrandRule> brand_rules;
};

struct Finding {
    std::string rule;
    int score = 0;
    std::string reason;
};

enum class Verdict { Ham, Review, Spam };

// Correlation-adjusted Bayes estimate used for active scoring. The raw Naive
// Bayes probability remains available as a diagnostic comparison.
struct BayesCorrelationDiagnostics {
    double probability = 0.0;
    double log_odds = 0.0;
    double evidence_log_odds = 0.0;
    double adjustment_scale = 0.0;
    std::size_t features = 0;
    std::size_t vocabulary_features = 0;
};

struct Result {
    Verdict verdict = Verdict::Ham;
    int score = 0;
    double bayes_probability = 0.0; // Raw Naive Bayes estimate, retained for diagnostics.
    double bayes_scoring_probability = 0.0; // Capped correlation-adjusted estimate used for scoring.
    BayesCorrelationDiagnostics bayes_correlation;
    // Privacy-safe diagnostics: booleans/counts only; never retain matched text or domains.
    std::size_t brand_rules_checked = 0;
    bool brand_rule_matched = false;
    bool brand_subject_match = false;
    bool brand_display_match = false;
    bool brand_from_domain_present = false;
    bool brand_from_allowed = false;
    std::size_t brand_url_hosts_checked = 0;
    bool brand_url_domain_mismatch = false;
    std::vector<Finding> findings;
};

class BayesianModel {
public:
    explicit BayesianModel(std::size_t max_vocabulary = 50000);
    void train(const std::string& text, bool spam);
    double spam_probability(const std::string& text) const;
    BayesCorrelationDiagnostics compare_correlation_adjusted(const std::string& text) const;
    std::size_t spam_samples() const noexcept { return spam_samples_; }
    std::size_t ham_samples() const noexcept { return ham_samples_; }
    std::size_t vocabulary_size() const noexcept { return words_.size(); }
    std::size_t known_token_count(const std::vector<std::string>& tokens) const;
    std::size_t max_vocabulary() const noexcept { return max_vocabulary_; }
    struct TokenCount { std::string token; std::size_t spam_docs = 0; std::size_t ham_docs = 0; };
    void restore(std::size_t spam_samples, std::size_t ham_samples,
                 const std::vector<TokenCount>& token_counts);
    // Removes low-frequency terms until the requested vocabulary limit is met.
    std::size_t compact(std::size_t max_words, std::size_t min_total_frequency = 1);
    // Applies proportional decay to all learned document counts (0 < factor < 1).
    void decay(double factor);

private:
    struct Counts { std::size_t spam = 0; std::size_t ham = 0; };
    std::unordered_map<std::string, Counts> words_;
    std::size_t spam_samples_ = 0;
    std::size_t ham_samples_ = 0;
    std::size_t max_vocabulary_ = 50000;
};

class Filter {
public:
    explicit Filter(Settings settings = {});
    Result classify(const Message& message, const BayesianModel* model = nullptr) const;

private:
    Settings settings_;
};

std::string classifier_text(const Message& message);
std::vector<std::string> tokenize(const std::string& text);

} // namespace beckyas
