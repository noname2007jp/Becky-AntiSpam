#pragma once

#include "antispam.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

struct sqlite3;

namespace beckyas {

enum class TrainStatus { Trained, Reclassified, Duplicate, Error };

enum class LocalListType : int {
    TrustedSender = 0,
    TrustedDomain = 1,
    BlockedSender = 2,
    BlockedDomain = 3,
    MaliciousUrlDomain = 4
};

struct LocalListEntry {
    LocalListType type = LocalListType::BlockedSender;
    std::string value;
    std::string note;
    std::int64_t created_utc = 0;
};

struct StoreStats {
    std::size_t spam_samples = 0;
    std::size_t ham_samples = 0;
    std::size_t vocabulary_size = 0;
    std::size_t training_receipts = 0;
    std::uint64_t database_bytes = 0;
};

struct EvaluationDiagnostics {
    std::size_t token_count = 0;
    std::size_t known_token_count = 0;
    std::size_t ascii_tokens = 0;
    std::size_t non_ascii_tokens = 0;
    std::vector<Finding> findings;
};

struct RuleImpact {
    std::string rule;
    std::size_t ham_hits = 0;
    std::size_t false_positive_spam_hits = 0;
    std::size_t false_positive_review_hits = 0;
    std::size_t false_positive_spam_positive_score_hits = 0;
    std::size_t false_positive_spam_positive_score_total = 0;
    std::size_t false_positive_spam_zero_score_hits = 0;
};

struct EvaluationAnalysis {
    std::size_t labeled_samples = 0;
    std::size_t ham_samples = 0;
    std::size_t spam_samples = 0;
    std::size_t false_positive_spam = 0;
    std::size_t false_positive_review = 0;
    std::size_t false_negative_ham = 0;
    std::size_t spam_review = 0;
    double false_positive_avg_bayes = 0.0;
    double false_positive_avg_shadow = 0.0;
    double false_positive_avg_unknown_ratio = 0.0;
    double false_negative_avg_bayes = 0.0;
    double false_negative_avg_shadow = 0.0;
    double false_negative_avg_unknown_ratio = 0.0;
    double false_positive_avg_non_ascii_ratio = 0.0;
    double false_positive_avg_spam_prior = 0.0;
    std::size_t false_positive_extreme_bayes = 0;
    std::size_t false_positive_shadow_paired_samples = 0;
    double false_positive_paired_avg_bayes = 0.0;
    double false_positive_paired_avg_shadow = 0.0;
    std::size_t false_positive_shadow_reduced = 0;
    std::vector<RuleImpact> false_positive_rules;
};

struct RuleCounterfactualMetrics {
    std::string rule;
    int reduction_percent = 0;
    std::size_t eligible_samples = 0;
    std::size_t ham_as_ham = 0;
    std::size_t ham_as_review = 0;
    std::size_t ham_as_spam = 0;
    std::size_t ham_spam_before = 0;
    std::size_t spam_as_ham = 0;
    std::size_t spam_as_review = 0;
    std::size_t spam_as_spam = 0;
};

struct EvaluationThresholdMetrics {
    int review_threshold = 0;
    int spam_threshold = 0;
    std::size_t ham_as_ham = 0;
    std::size_t ham_as_review = 0;
    std::size_t ham_as_spam = 0;
    std::size_t spam_as_ham = 0;
    std::size_t spam_as_review = 0;
    std::size_t spam_as_spam = 0;
};

struct BayesProbabilityMetrics {
    std::size_t samples = 0;
    std::size_t spam_samples = 0;
    std::size_t ham_samples = 0;
    double current_brier_score = 0.0;
    double correlation_brier_score = 0.0;
    double current_log_loss = 0.0;
    double correlation_log_loss = 0.0;
};

class SqliteStore {
public:
    explicit SqliteStore(std::string database_path, std::size_t max_vocabulary = 50000);
    ~SqliteStore();

    SqliteStore(const SqliteStore&) = delete;
    SqliteStore& operator=(const SqliteStore&) = delete;

    bool open(std::string* error = nullptr);
    void close() noexcept;
    bool is_open() const noexcept;

    // message_hash must be a lowercase or uppercase 64-character SHA-256 hex digest.
    // The caller computes it from a documented canonical message representation.
    TrainStatus train_once(const std::string& message_hash,
                           const std::string& text,
                           bool spam,
                           std::string* error = nullptr);

    // Evaluation labels are independent from Bayes training.
    bool set_evaluation_label(const std::string& message_hash, bool spam,
                              std::string* error = nullptr);
    // Atomically persist ground truth and the classifier output without training.
    // predicted_verdict: 0=Ham, 1=Review, 2=Spam.
    bool record_evaluation_result(const std::string& message_hash, bool actual_spam,
                                  int predicted_verdict, int score,
                                  double bayes_probability,
                                  std::size_t ham_samples, std::size_t spam_samples,
                                  std::string* error = nullptr);
    bool record_evaluation_result(const std::string& message_hash, bool actual_spam,
                                  int predicted_verdict, int score,
                                  double bayes_probability,
                                  std::size_t ham_samples, std::size_t spam_samples,
                                  double bayes_corr_probability,
                                  double bayes_corr_evidence,
                                  std::size_t bayes_corr_features,
                                  std::string* error);
    bool record_evaluation_diagnostics(const std::string& message_hash,
                                       const EvaluationDiagnostics& diagnostics,
                                       std::string* error = nullptr);
    bool get_evaluation_analysis(EvaluationAnalysis& analysis,
                                 std::string* error = nullptr) const;
    // Reclassify stored evaluation scores with alternate thresholds without modifying data.
    bool simulate_evaluation_thresholds(int review_threshold, int spam_threshold,
                                        EvaluationThresholdMetrics& metrics,
                                        std::string* error = nullptr) const;
    // Read-only leave-one-rule-out simulation. Only rows whose stored score can
    // be reconstructed from persisted findings are included.
    bool simulate_evaluation_rule_removal(
        std::vector<RuleCounterfactualMetrics>& metrics,
        int review_threshold, int spam_threshold,
        std::string* error = nullptr) const;
    bool simulate_evaluation_rule_reduction(
        RuleCounterfactualMetrics& metrics, const std::string& rule,
        int reduction_percent, int review_threshold, int spam_threshold,
        std::string* error = nullptr) const;
    bool load_model(BayesianModel& model, std::string* error = nullptr) const;
    bool get_stats(StoreStats& stats, std::string* error = nullptr) const;
    // Compare current and shadow Bayes probabilities against persisted ground truth.
    // Rows without a shadow probability (older evaluations) are excluded.
    bool get_bayes_probability_metrics(BayesProbabilityMetrics& metrics,
                                       std::string* error = nullptr) const;

    // Local sender/domain/URL-domain lists. Values are normalized to lowercase ASCII.
    bool add_local_list_entry(LocalListType type, const std::string& value,
                              const std::string& note = {}, std::string* error = nullptr);
    bool remove_local_list_entry(LocalListType type, const std::string& value,
                                 std::string* error = nullptr);
    bool has_local_list_entry(LocalListType type, const std::string& value,
                              bool& found, std::string* error = nullptr) const;
    bool get_local_list_entries(std::vector<LocalListEntry>& entries,
                                std::string* error = nullptr) const;

    // Removes rare/excess vocabulary and receipts older than receipt_retention_days.
    bool compact(std::size_t max_vocabulary,
                 std::size_t min_total_frequency,
                 int receipt_retention_days,
                 std::string* error = nullptr);

    bool integrity_check(std::string& result, std::string* error = nullptr) const;
    bool backup_to(const std::string& destination_path, std::string* error = nullptr) const;

private:
    std::string database_path_;
    sqlite3* db_ = nullptr;
    std::size_t max_vocabulary_ = 50000;
};

} // namespace beckyas
