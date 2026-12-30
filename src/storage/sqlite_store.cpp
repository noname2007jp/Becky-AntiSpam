#include "sqlite_store.hpp"

#include <sqlite3.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cctype>
#include <filesystem>
#include <initializer_list>
#include <exception>
#include <limits>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace beckyas {
namespace {

class Statement {
public:
    Statement(sqlite3* db, const char* sql) : db_(db) {
        rc_ = sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr);
    }
    ~Statement() { if (stmt_) sqlite3_finalize(stmt_); }
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;
    bool ok() const { return rc_ == SQLITE_OK && stmt_ != nullptr; }
    sqlite3_stmt* get() const { return stmt_; }
private:
    sqlite3* db_;
    sqlite3_stmt* stmt_ = nullptr;
    int rc_ = SQLITE_ERROR;
};

bool exec(sqlite3* db, const char* sql, std::string* error) {
    char* message = nullptr;
    const int rc = sqlite3_exec(db, sql, nullptr, nullptr, &message);
    if (rc == SQLITE_OK) return true;
    if (error) *error = message ? message : sqlite3_errmsg(db);
    sqlite3_free(message);
    return false;
}

void set_error(sqlite3* db, std::string* error, const char* fallback) {
    if (error) *error = db ? sqlite3_errmsg(db) : fallback;
}

bool valid_hash(const std::string& hash) {
    if (hash.size() != 64) return false;
    return std::all_of(hash.begin(), hash.end(), [](unsigned char c) {
        return std::isxdigit(c) != 0;
    });
}

std::string normalize_hash(std::string hash) {
    std::transform(hash.begin(), hash.end(), hash.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return hash;
}

std::int64_t now_utc() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

bool begin(sqlite3* db, std::string* error) {
    return exec(db, "BEGIN IMMEDIATE", error);
}
void rollback(sqlite3* db) { sqlite3_exec(db, "ROLLBACK", nullptr, nullptr, nullptr); }

bool has_required_columns(sqlite3* db, const char* table,
                          std::initializer_list<const char*> required,
                          std::string* error) {
    const std::string sql = std::string("PRAGMA table_info(") + table + ")";
    Statement columns(db, sql.c_str());
    if (!columns.ok()) {
        set_error(db, error, "データベース構造を確認できません");
        return false;
    }
    std::unordered_set<std::string> found;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(columns.get())) == SQLITE_ROW) {
        const auto* name = reinterpret_cast<const char*>(sqlite3_column_text(columns.get(), 1));
        if (name) found.emplace(name);
    }
    if (rc != SQLITE_DONE) {
        set_error(db, error, "データベース構造を読み込めません");
        return false;
    }
    for (const auto* name : required) {
        if (found.find(name) == found.end()) {
            if (error) *error = std::string("データベースの必須カラムがありません: ") +
                table + "." + name;
            return false;
        }
    }
    return true;
}

bool ensure_column(sqlite3* db, const char* table, const char* column,
                   const char* definition, std::string* error) {
    bool found = false;
    {
        const std::string sql = std::string("PRAGMA table_info(") + table + ")";
        Statement columns(db, sql.c_str());
        if (!columns.ok()) {
            set_error(db, error, "データベース構造を確認できません");
            return false;
        }
        int rc = SQLITE_OK;
        while ((rc = sqlite3_step(columns.get())) == SQLITE_ROW) {
            const auto* name = reinterpret_cast<const char*>(sqlite3_column_text(columns.get(), 1));
            if (name && std::string(name) == column) {
                found = true;
                break;
            }
        }
        if (!found && rc != SQLITE_DONE) {
            set_error(db, error, "データベース構造を読み込めません");
            return false;
        }
    }
    if (found) return true;

    // Finalize PRAGMA table_info before changing the schema.
    const std::string alter = std::string("ALTER TABLE ") + table +
        " ADD COLUMN " + column + " " + definition;
    return exec(db, alter.c_str(), error);
}

} // namespace

SqliteStore::SqliteStore(std::string database_path, std::size_t max_vocabulary)
    : database_path_(std::move(database_path)),
      max_vocabulary_(std::max<std::size_t>(1, max_vocabulary)) {}

SqliteStore::~SqliteStore() { close(); }

bool SqliteStore::is_open() const noexcept { return db_ != nullptr; }

void SqliteStore::close() noexcept {
    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

bool SqliteStore::open(std::string* error) {
    if (db_) return true;
    if (database_path_.empty()) {
        if (error) *error = "データベースパスが空です";
        return false;
    }

    try {
        const auto parent = std::filesystem::u8path(database_path_).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent);
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return false;
    }

    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX;
    const int rc = sqlite3_open_v2(database_path_.c_str(), &db_, flags, nullptr);
    if (rc != SQLITE_OK) {
        set_error(db_, error, "SQLiteを開けません");
        close();
        return false;
    }

    sqlite3_busy_timeout(db_, 5000);
    if (!exec(db_, "PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;", error) ||
        !exec(db_,
            "CREATE TABLE IF NOT EXISTS meta ("
            " key TEXT PRIMARY KEY, value INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS token_stats ("
            " token TEXT PRIMARY KEY,"
            " spam_docs INTEGER NOT NULL DEFAULT 0 CHECK(spam_docs>=0),"
            " ham_docs INTEGER NOT NULL DEFAULT 0 CHECK(ham_docs>=0),"
            " last_seen_utc INTEGER NOT NULL DEFAULT 0);"
            "CREATE INDEX IF NOT EXISTS idx_token_stats_last_seen ON token_stats(last_seen_utc);"
            "CREATE TABLE IF NOT EXISTS training_receipts ("
            " message_hash TEXT PRIMARY KEY CHECK(length(message_hash)=64),"
            " label INTEGER NOT NULL CHECK(label IN (0,1)),"
            " trained_utc INTEGER NOT NULL);"
            "CREATE INDEX IF NOT EXISTS idx_training_receipts_trained ON training_receipts(trained_utc);"
            "CREATE TABLE IF NOT EXISTS local_lists ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " list_type INTEGER NOT NULL CHECK(list_type BETWEEN 0 AND 4),"
            " value TEXT NOT NULL COLLATE NOCASE,"
            " note TEXT NOT NULL DEFAULT '',"
            " created_utc INTEGER NOT NULL,"
            " UNIQUE(list_type,value));"
            "CREATE INDEX IF NOT EXISTS idx_local_lists_type ON local_lists(list_type,value);",
            error)) {
        close();
        return false;
    }

    int schema_version = 0;
    {
        Statement version(db_, "PRAGMA user_version");
        if (!version.ok() || sqlite3_step(version.get()) != SQLITE_ROW) {
            set_error(db_, error, "スキーマバージョンを確認できません");
            close();
            return false;
        }
        schema_version = sqlite3_column_int(version.get(), 0);
    }
    // Newer schema versions may add independent tables/columns. Accept a
    // forward-version DB when the stable core tables still expose the columns
    // this build requires. Never downgrade or rewrite user_version.
    if (schema_version < 0) {
        if (error) *error = "データベースのスキーマバージョンが不正です";
        close();
        return false;
    }
    if (schema_version == 0 && !exec(db_, "PRAGMA user_version=1", error)) {
        close();
        return false;
    }
    if (schema_version < 2) {
        if (!exec(db_,
            "CREATE TABLE IF NOT EXISTS evaluation_labels ("
            " message_hash TEXT PRIMARY KEY CHECK(length(message_hash)=64),"
            " label INTEGER NOT NULL CHECK(label IN (0,1)),"
            " labeled_utc INTEGER NOT NULL);"
            "CREATE INDEX IF NOT EXISTS idx_evaluation_labels_labeled ON evaluation_labels(labeled_utc);"
            "PRAGMA user_version=2;", error)) {
            close();
            return false;
        }
    }

    // Keep classifier snapshots alongside ground-truth labels. Existing schema-v7
    // databases may already have a richer version of this table; IF NOT EXISTS
    // preserves it and this implementation writes only the stable core columns.
    if (!exec(db_,
        "CREATE TABLE IF NOT EXISTS evaluation_results ("
        " message_hash TEXT PRIMARY KEY CHECK(length(message_hash)=64),"
        " actual_label INTEGER CHECK(actual_label IN (0,1)),"
        " predicted_verdict INTEGER NOT NULL CHECK(predicted_verdict IN (0,1,2)),"
        " score INTEGER NOT NULL,"
        " bayes_probability REAL NOT NULL,"
        " ham_samples INTEGER NOT NULL DEFAULT 0,"
        " spam_samples INTEGER NOT NULL DEFAULT 0,"
        " predicted_utc INTEGER NOT NULL,"
        " labeled_utc INTEGER,"
        " comparison_score INTEGER NOT NULL DEFAULT 0,"
        " comparison_verdict INTEGER,"
        " diagnostic_case INTEGER NOT NULL DEFAULT 0,"
        " comparison_v2_verdict INTEGER,"
        " bayes_corr_probability REAL,"
        " bayes_corr_evidence REAL,"
        " bayes_corr_features INTEGER NOT NULL DEFAULT 0);",
        error)) {
        close();
        return false;
    }

    // Privacy-safe analysis metadata: aggregate token counts and rule IDs only.
    if (!exec(db_,
        "CREATE TABLE IF NOT EXISTS evaluation_diagnostics ("
        " message_hash TEXT PRIMARY KEY CHECK(length(message_hash)=64),"
        " token_count INTEGER NOT NULL DEFAULT 0,"
        " known_token_count INTEGER NOT NULL DEFAULT 0,"
        " ascii_tokens INTEGER NOT NULL DEFAULT 0,"
        " non_ascii_tokens INTEGER NOT NULL DEFAULT 0);"
        "CREATE TABLE IF NOT EXISTS evaluation_rule_findings ("
        " message_hash TEXT NOT NULL CHECK(length(message_hash)=64),"
        " rule_id TEXT NOT NULL,"
        " score INTEGER NOT NULL,"
        " PRIMARY KEY(message_hash,rule_id));"
        "CREATE INDEX IF NOT EXISTS idx_eval_rule_findings_rule "
        "ON evaluation_rule_findings(rule_id);",
        error)) {
        close();
        return false;
    }

    // Older evaluation databases may predate shadow-Bayes columns. Add only
    // the missing diagnostic columns; preserve all existing evaluation rows.
    if (!ensure_column(db_, "evaluation_results", "bayes_corr_probability",
                       "REAL", error) ||
        !ensure_column(db_, "evaluation_results", "bayes_corr_evidence",
                       "REAL", error) ||
        !ensure_column(db_, "evaluation_results", "bayes_corr_features",
                       "INTEGER NOT NULL DEFAULT 0", error)) {
        close();
        return false;
    }

    if (!has_required_columns(db_, "meta", {"key", "value"}, error) ||
        !has_required_columns(db_, "token_stats",
            {"token", "spam_docs", "ham_docs", "last_seen_utc"}, error) ||
        !has_required_columns(db_, "training_receipts",
            {"message_hash", "label", "trained_utc"}, error) ||
        !has_required_columns(db_, "evaluation_labels",
            {"message_hash", "label", "labeled_utc"}, error)) {
        close();
        return false;
    }
    return true;
}

TrainStatus SqliteStore::train_once(const std::string& message_hash,
                                    const std::string& text,
                                    bool spam,
                                    std::string* error) {
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return TrainStatus::Error;
    }
    if (!valid_hash(message_hash)) {
        if (error) *error = "message_hashにはSHA-256の64桁16進数を指定してください";
        return TrainStatus::Error;
    }
    if (text.size() > 1024 * 1024) {
        if (error) *error = "学習対象テキストが1MiBを超えています";
        return TrainStatus::Error;
    }
    if (!begin(db_, error)) return TrainStatus::Error;

    const auto hash = normalize_hash(message_hash);
    bool reclassify = false;
    bool old_spam = false;
    {
        Statement receipt(db_,
            "INSERT INTO training_receipts(message_hash,label,trained_utc) VALUES(?1,?2,?3)");
        if (!receipt.ok()) {
            set_error(db_, error, "学習履歴SQLを準備できません");
            rollback(db_);
            return TrainStatus::Error;
        }
        sqlite3_bind_text(receipt.get(), 1, hash.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(receipt.get(), 2, spam ? 1 : 0);
        sqlite3_bind_int64(receipt.get(), 3, now_utc());
        const int receipt_rc = sqlite3_step(receipt.get());
        if ((receipt_rc & 0xff) == SQLITE_CONSTRAINT) {
            Statement existing(db_, "SELECT label FROM training_receipts WHERE message_hash=?1");
            if (!existing.ok()) {
                set_error(db_, error, "既存学習履歴SQLを準備できません");
                rollback(db_);
                return TrainStatus::Error;
            }
            sqlite3_bind_text(existing.get(), 1, hash.c_str(), -1, SQLITE_TRANSIENT);
            if (sqlite3_step(existing.get()) != SQLITE_ROW) {
                set_error(db_, error, "既存学習履歴を確認できません");
                rollback(db_);
                return TrainStatus::Error;
            }
            old_spam = sqlite3_column_int(existing.get(), 0) == 1;
            if (old_spam == spam) {
                rollback(db_);
                return TrainStatus::Duplicate;
            }
            reclassify = true;
        } else if (receipt_rc != SQLITE_DONE) {
            set_error(db_, error, "学習履歴を登録できません");
            rollback(db_);
            return TrainStatus::Error;
        }
    }

    if (reclassify) {
        Statement update(db_,
            "UPDATE training_receipts SET label=?1,trained_utc=?2 WHERE message_hash=?3");
        if (!update.ok()) {
            set_error(db_, error, "学習ラベル更新SQLを準備できません");
            rollback(db_);
            return TrainStatus::Error;
        }
        sqlite3_bind_int(update.get(), 1, spam ? 1 : 0);
        sqlite3_bind_int64(update.get(), 2, now_utc());
        sqlite3_bind_text(update.get(), 3, hash.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(update.get()) != SQLITE_DONE) {
            set_error(db_, error, "学習ラベルを更新できません");
            rollback(db_);
            return TrainStatus::Error;
        }
    }

    const auto tokens = tokenize(text);
    std::unordered_set<std::string> unique(tokens.begin(), tokens.end());
    Statement upsert(db_,
        "INSERT INTO token_stats(token,spam_docs,ham_docs,last_seen_utc) "
        "VALUES(?1,?2,?3,?4) "
        "ON CONFLICT(token) DO UPDATE SET "
        "spam_docs=MAX(0,spam_docs+?5),"
        "ham_docs=MAX(0,ham_docs+?6),"
        "last_seen_utc=excluded.last_seen_utc");
    if (!upsert.ok()) {
        set_error(db_, error, "単語統計SQLを準備できません");
        rollback(db_);
        return TrainStatus::Error;
    }
    const int old_spam_delta = reclassify && old_spam ? 1 : 0;
    const int old_ham_delta = reclassify && !old_spam ? 1 : 0;
    const int spam_delta = (spam ? 1 : 0) - old_spam_delta;
    const int ham_delta = (spam ? 0 : 1) - old_ham_delta;
    const auto timestamp = now_utc();
    for (const auto& token : unique) {
        sqlite3_reset(upsert.get());
        sqlite3_clear_bindings(upsert.get());
        sqlite3_bind_text(upsert.get(), 1, token.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(upsert.get(), 2, spam ? 1 : 0);
        sqlite3_bind_int(upsert.get(), 3, spam ? 0 : 1);
        sqlite3_bind_int64(upsert.get(), 4, timestamp);
        sqlite3_bind_int(upsert.get(), 5, spam_delta);
        sqlite3_bind_int(upsert.get(), 6, ham_delta);
        if (sqlite3_step(upsert.get()) != SQLITE_DONE) {
            set_error(db_, error, "単語統計を更新できません");
            rollback(db_);
            return TrainStatus::Error;
        }
    }

    Statement samples(db_,
        "INSERT INTO meta(key,value) VALUES(?1,?2) "
        "ON CONFLICT(key) DO UPDATE SET value=MAX(0,value+excluded.value)");
    if (!samples.ok()) {
        set_error(db_, error, "学習件数SQLを準備できません");
        rollback(db_);
        return TrainStatus::Error;
    }
    const int sample_deltas[2] = {spam_delta, ham_delta};
    const char* sample_keys[2] = {"spam_samples", "ham_samples"};
    for (int i = 0; i < 2; ++i) {
        if (sample_deltas[i] == 0) continue;
        sqlite3_reset(samples.get());
        sqlite3_clear_bindings(samples.get());
        sqlite3_bind_text(samples.get(), 1, sample_keys[i], -1, SQLITE_STATIC);
        sqlite3_bind_int(samples.get(), 2, sample_deltas[i]);
        if (sqlite3_step(samples.get()) != SQLITE_DONE) {
            set_error(db_, error, "学習件数を更新できません");
            rollback(db_);
            return TrainStatus::Error;
        }
    }

    std::size_t current_vocabulary = 0;
    {
        Statement count(db_, "SELECT count(*) FROM token_stats");
        if (!count.ok() || sqlite3_step(count.get()) != SQLITE_ROW) {
            set_error(db_, error, "語彙数を確認できません");
            rollback(db_);
            return TrainStatus::Error;
        }
        current_vocabulary = static_cast<std::size_t>(sqlite3_column_int64(count.get(), 0));
    }
    const auto extra = std::max<std::size_t>(100, max_vocabulary_ / 20);
    const auto trigger = max_vocabulary_ > std::numeric_limits<std::size_t>::max() - extra
        ? std::numeric_limits<std::size_t>::max() : max_vocabulary_ + extra;
    if (current_vocabulary > trigger) {
        Statement prune(db_,
            "DELETE FROM token_stats WHERE token NOT IN ("
            " SELECT token FROM token_stats ORDER BY (spam_docs+ham_docs) DESC, token ASC LIMIT ?1)");
        if (!prune.ok()) {
            set_error(db_, error, "語彙上限SQLを準備できません");
            rollback(db_);
            return TrainStatus::Error;
        }
        sqlite3_bind_int64(prune.get(), 1, static_cast<sqlite3_int64>(
            std::min<std::size_t>(max_vocabulary_,
                static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))));
        if (sqlite3_step(prune.get()) != SQLITE_DONE) {
            set_error(db_, error, "語彙上限を適用できません");
            rollback(db_);
            return TrainStatus::Error;
        }
    }

    if (!exec(db_, "COMMIT", error)) {
        rollback(db_);
        return TrainStatus::Error;
    }
    return reclassify ? TrainStatus::Reclassified : TrainStatus::Trained;
}

bool SqliteStore::set_evaluation_label(const std::string& message_hash,
                                         bool spam,
                                         std::string* error) {
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    if (!valid_hash(message_hash)) {
        if (error) *error = "message_hashにはSHA-256の64桁16進数を指定してください";
        return false;
    }
    Statement label(db_,
        "INSERT INTO evaluation_labels(message_hash,label,labeled_utc) VALUES(?1,?2,?3) "
        "ON CONFLICT(message_hash) DO UPDATE SET label=excluded.label,labeled_utc=excluded.labeled_utc");
    if (!label.ok()) {
        set_error(db_, error, "評価ラベルSQLを準備できません");
        return false;
    }
    const auto hash = normalize_hash(message_hash);
    sqlite3_bind_text(label.get(), 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(label.get(), 2, spam ? 1 : 0);
    sqlite3_bind_int64(label.get(), 3, now_utc());
    if (sqlite3_step(label.get()) != SQLITE_DONE) {
        set_error(db_, error, "評価ラベルを保存できません");
        return false;
    }
    return true;
}

bool SqliteStore::record_evaluation_result(const std::string& message_hash,
                                                bool actual_spam,
                                                int predicted_verdict,
                                                int score,
                                                double bayes_probability,
                                                std::size_t ham_samples,
                                                std::size_t spam_samples,
                                                std::string* error) {
    return record_evaluation_result(message_hash, actual_spam, predicted_verdict,
        score, bayes_probability, ham_samples, spam_samples, 0.0, 0.0, 0, error);
}

bool SqliteStore::record_evaluation_result(const std::string& message_hash,
                                                bool actual_spam,
                                                int predicted_verdict,
                                                int score,
                                                double bayes_probability,
                                                std::size_t ham_samples,
                                                std::size_t spam_samples,
                                                double bayes_corr_probability,
                                                double bayes_corr_evidence,
                                                std::size_t bayes_corr_features,
                                                std::string* error) {
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    if (!valid_hash(message_hash)) {
        if (error) *error = "message_hashにはSHA-256の64桁16進数を指定してください";
        return false;
    }
    if (predicted_verdict < 0 || predicted_verdict > 2 ||
        !std::isfinite(bayes_probability) ||
        bayes_probability < 0.0 || bayes_probability > 1.0 ||
        !std::isfinite(bayes_corr_probability) ||
        bayes_corr_probability < 0.0 || bayes_corr_probability > 1.0 ||
        !std::isfinite(bayes_corr_evidence)) {
        if (error) *error = "評価結果の判定値またはBayes確率が不正です";
        return false;
    }
    if (!has_required_columns(db_, "evaluation_results",
            {"message_hash", "actual_label", "predicted_verdict", "score",
             "bayes_probability", "ham_samples", "spam_samples",
             "predicted_utc", "labeled_utc", "bayes_corr_probability",
             "bayes_corr_evidence", "bayes_corr_features"}, error)) {
        return false;
    }
    if (!begin(db_, error)) return false;

    const auto hash = normalize_hash(message_hash);
    const auto timestamp = now_utc();
    Statement label(db_,
        "INSERT INTO evaluation_labels(message_hash,label,labeled_utc) VALUES(?1,?2,?3) "
        "ON CONFLICT(message_hash) DO UPDATE SET "
        "label=excluded.label,labeled_utc=excluded.labeled_utc");
    if (!label.ok()) {
        set_error(db_, error, "評価ラベルSQLを準備できません");
        rollback(db_);
        return false;
    }
    sqlite3_bind_text(label.get(), 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(label.get(), 2, actual_spam ? 1 : 0);
    sqlite3_bind_int64(label.get(), 3, timestamp);
    if (sqlite3_step(label.get()) != SQLITE_DONE) {
        set_error(db_, error, "評価ラベルを保存できません");
        rollback(db_);
        return false;
    }

    Statement result(db_,
        "INSERT INTO evaluation_results(message_hash,actual_label,predicted_verdict,"
        "score,bayes_probability,ham_samples,spam_samples,predicted_utc,labeled_utc,"
        "bayes_corr_probability,bayes_corr_evidence,bayes_corr_features) "
        "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?8,?9,?10,?11) "
        "ON CONFLICT(message_hash) DO UPDATE SET "
        "actual_label=excluded.actual_label,"
        "predicted_verdict=excluded.predicted_verdict,"
        "score=excluded.score,"
        "bayes_probability=excluded.bayes_probability,"
        "ham_samples=excluded.ham_samples,"
        "spam_samples=excluded.spam_samples,"
        "predicted_utc=excluded.predicted_utc,"
        "labeled_utc=excluded.labeled_utc,"
        "bayes_corr_probability=excluded.bayes_corr_probability,"
        "bayes_corr_evidence=excluded.bayes_corr_evidence,"
        "bayes_corr_features=excluded.bayes_corr_features");
    if (!result.ok()) {
        set_error(db_, error, "評価結果SQLを準備できません");
        rollback(db_);
        return false;
    }
    sqlite3_bind_text(result.get(), 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(result.get(), 2, actual_spam ? 1 : 0);
    sqlite3_bind_int(result.get(), 3, predicted_verdict);
    sqlite3_bind_int(result.get(), 4, score);
    sqlite3_bind_double(result.get(), 5, bayes_probability);
    sqlite3_bind_int64(result.get(), 6, static_cast<sqlite3_int64>(
        std::min<std::size_t>(ham_samples,
            static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))));
    sqlite3_bind_int64(result.get(), 7, static_cast<sqlite3_int64>(
        std::min<std::size_t>(spam_samples,
            static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))));
    sqlite3_bind_int64(result.get(), 8, timestamp);
    sqlite3_bind_double(result.get(), 9, bayes_corr_probability);
    sqlite3_bind_double(result.get(), 10, bayes_corr_evidence);
    sqlite3_bind_int64(result.get(), 11, static_cast<sqlite3_int64>(
        std::min<std::size_t>(bayes_corr_features,
            static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))));
    if (sqlite3_step(result.get()) != SQLITE_DONE) {
        set_error(db_, error, "評価結果を保存できません");
        rollback(db_);
        return false;
    }

    if (!exec(db_, "COMMIT", error)) {
        rollback(db_);
        return false;
    }
    return true;
}

bool SqliteStore::record_evaluation_diagnostics(
    const std::string& message_hash, const EvaluationDiagnostics& diagnostics,
    std::string* error) {
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    if (!valid_hash(message_hash) || diagnostics.known_token_count > diagnostics.token_count ||
        diagnostics.findings.size() > 256) {
        if (error) *error = "評価診断データが不正です";
        return false;
    }
    const auto hash = normalize_hash(message_hash);
    if (!begin(db_, error)) return false;
    Statement profile(db_,
        "INSERT INTO evaluation_diagnostics(message_hash,token_count,known_token_count,ascii_tokens,non_ascii_tokens) "
        "VALUES(?1,?2,?3,?4,?5) ON CONFLICT(message_hash) DO UPDATE SET "
        "token_count=excluded.token_count,known_token_count=excluded.known_token_count,"
        "ascii_tokens=excluded.ascii_tokens,non_ascii_tokens=excluded.non_ascii_tokens");
    if (!profile.ok()) { set_error(db_, error, "評価診断SQLを準備できません"); rollback(db_); return false; }
    sqlite3_bind_text(profile.get(),1,hash.c_str(),-1,SQLITE_TRANSIENT);
    const auto bind_size=[&](int i,std::size_t n){sqlite3_bind_int64(profile.get(),i,static_cast<sqlite3_int64>(
        std::min<std::size_t>(n,static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()))));};
    bind_size(2,diagnostics.token_count); bind_size(3,diagnostics.known_token_count);
    bind_size(4,diagnostics.ascii_tokens); bind_size(5,diagnostics.non_ascii_tokens);
    if(sqlite3_step(profile.get())!=SQLITE_DONE){set_error(db_,error,"評価診断を保存できません");rollback(db_);return false;}
    Statement del(db_,"DELETE FROM evaluation_rule_findings WHERE message_hash=?1");
    if(!del.ok()){set_error(db_,error,"既存ルール診断を削除できません");rollback(db_);return false;}
    sqlite3_bind_text(del.get(),1,hash.c_str(),-1,SQLITE_TRANSIENT);
    if(sqlite3_step(del.get())!=SQLITE_DONE){set_error(db_,error,"既存ルール診断を更新できません");rollback(db_);return false;}
    Statement ins(db_,"INSERT INTO evaluation_rule_findings(message_hash,rule_id,score) VALUES(?1,?2,?3) "
        "ON CONFLICT(message_hash,rule_id) DO UPDATE SET score=excluded.score");
    if(!ins.ok()){set_error(db_,error,"ルール診断SQLを準備できません");rollback(db_);return false;}
    for(const auto& item:diagnostics.findings){
        if(item.rule.empty()||item.rule.size()>128) continue;
        sqlite3_reset(ins.get());sqlite3_clear_bindings(ins.get());
        sqlite3_bind_text(ins.get(),1,hash.c_str(),-1,SQLITE_TRANSIENT);
        sqlite3_bind_text(ins.get(),2,item.rule.c_str(),-1,SQLITE_TRANSIENT);
        sqlite3_bind_int(ins.get(),3,item.score);
        if(sqlite3_step(ins.get())!=SQLITE_DONE){set_error(db_,error,"ルール診断を保存できません");rollback(db_);return false;}
    }
    if(!exec(db_,"COMMIT",error)){rollback(db_);return false;}
    return true;
}

bool SqliteStore::get_evaluation_analysis(EvaluationAnalysis& a,std::string* error) const {
    if(!db_){if(error)*error="データベースが開かれていません";return false;}
    a={};
    Statement q(db_,
        "SELECT COUNT(*),SUM(CASE WHEN e.actual_label=0 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=1 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=0 AND e.predicted_verdict=1 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=1 AND e.predicted_verdict=0 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=1 AND e.predicted_verdict=1 THEN 1 ELSE 0 END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 THEN e.bayes_probability END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 THEN e.bayes_corr_probability END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 THEN "
        "CAST(d.token_count-d.known_token_count AS REAL)/NULLIF(d.token_count,0) END),"
        "AVG(CASE WHEN e.actual_label=1 AND e.predicted_verdict=0 THEN e.bayes_probability END),"
        "AVG(CASE WHEN e.actual_label=1 AND e.predicted_verdict=0 THEN e.bayes_corr_probability END),"
        "AVG(CASE WHEN e.actual_label=1 AND e.predicted_verdict=0 THEN "
        "CAST(d.token_count-d.known_token_count AS REAL)/NULLIF(d.token_count,0) END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 THEN "
        "CAST(d.non_ascii_tokens AS REAL)/NULLIF(d.token_count,0) END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 THEN "
        "CAST(e.spam_samples AS REAL)/NULLIF(e.ham_samples+e.spam_samples,0) END),"
        "SUM(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 AND e.bayes_probability>=0.95 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 AND "
        "e.bayes_corr_probability IS NOT NULL AND "
        "e.bayes_probability-e.bayes_corr_probability>=0.20 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 AND "
        "e.bayes_corr_probability IS NOT NULL THEN 1 ELSE 0 END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 AND "
        "e.bayes_corr_probability IS NOT NULL THEN e.bayes_probability END),"
        "AVG(CASE WHEN e.actual_label=0 AND e.predicted_verdict=2 AND "
        "e.bayes_corr_probability IS NOT NULL THEN e.bayes_corr_probability END) "
        "FROM evaluation_results e LEFT JOIN evaluation_diagnostics d ON d.message_hash=e.message_hash "
        "WHERE e.actual_label IS NOT NULL");
    if(!q.ok()||sqlite3_step(q.get())!=SQLITE_ROW){set_error(db_,error,"評価分析サマリーを読み込めません");return false;}
    const auto n=[&](int c){return static_cast<std::size_t>(std::max<sqlite3_int64>(0,sqlite3_column_int64(q.get(),c)));};
    const auto v=[&](int c){double x=sqlite3_column_double(q.get(),c);return std::isfinite(x)?x:0.0;};
    a.labeled_samples=n(0);a.ham_samples=n(1);a.spam_samples=n(2);
    a.false_positive_spam=n(3);a.false_positive_review=n(4);
    a.false_negative_ham=n(5);a.spam_review=n(6);
    a.false_positive_avg_bayes=v(7);a.false_positive_avg_shadow=v(8);
    a.false_positive_avg_unknown_ratio=v(9);a.false_negative_avg_bayes=v(10);
    a.false_negative_avg_shadow=v(11);a.false_negative_avg_unknown_ratio=v(12);
    a.false_positive_avg_non_ascii_ratio=v(13);
    a.false_positive_avg_spam_prior=v(14);
    a.false_positive_extreme_bayes=n(15);
    a.false_positive_shadow_reduced=n(16);
    a.false_positive_shadow_paired_samples=n(17);
    a.false_positive_paired_avg_bayes=v(18);
    a.false_positive_paired_avg_shadow=v(19);
    Statement rules(db_,
        "SELECT r.rule_id,COUNT(*),SUM(CASE WHEN e.predicted_verdict=2 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.predicted_verdict=1 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.predicted_verdict=2 AND r.score>0 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN e.predicted_verdict=2 AND r.score>0 THEN r.score ELSE 0 END),"
        "SUM(CASE WHEN e.predicted_verdict=2 AND r.score=0 THEN 1 ELSE 0 END) "
        "FROM evaluation_rule_findings r JOIN evaluation_results e ON e.message_hash=r.message_hash "
        "WHERE e.actual_label=0 GROUP BY r.rule_id "
        "ORDER BY SUM(CASE WHEN e.predicted_verdict=2 THEN 1 ELSE 0 END) DESC,"
        "SUM(CASE WHEN e.predicted_verdict=1 THEN 1 ELSE 0 END) DESC LIMIT 10");
    if(!rules.ok()){set_error(db_,error,"誤判定ルール分析SQLを準備できません");return false;}
    int rc;
    while((rc=sqlite3_step(rules.get()))==SQLITE_ROW){
        RuleImpact x;const auto* p=reinterpret_cast<const char*>(sqlite3_column_text(rules.get(),0));
        if(p)x.rule=p;x.ham_hits=static_cast<std::size_t>(std::max(0,sqlite3_column_int(rules.get(),1)));
        x.false_positive_spam_hits=static_cast<std::size_t>(std::max(0,sqlite3_column_int(rules.get(),2)));
        x.false_positive_review_hits=static_cast<std::size_t>(std::max(0,sqlite3_column_int(rules.get(),3)));
        x.false_positive_spam_positive_score_hits=static_cast<std::size_t>(std::max(0,sqlite3_column_int(rules.get(),4)));
        x.false_positive_spam_positive_score_total=static_cast<std::size_t>(std::max(0,sqlite3_column_int(rules.get(),5)));
        x.false_positive_spam_zero_score_hits=static_cast<std::size_t>(std::max(0,sqlite3_column_int(rules.get(),6)));
        a.false_positive_rules.push_back(std::move(x));
    }
    if(rc!=SQLITE_DONE){set_error(db_,error,"誤判定ルール分析を読み込めません");return false;}
    return true;
}

bool SqliteStore::simulate_evaluation_thresholds(
    int review_threshold, int spam_threshold,
    EvaluationThresholdMetrics& metrics, std::string* error) const {
    metrics = {};
    metrics.review_threshold = review_threshold;
    metrics.spam_threshold = spam_threshold;
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    if (review_threshold < 0 || review_threshold > 99 ||
        spam_threshold <= review_threshold || spam_threshold > 100) {
        if (error) *error = "判定閾値の範囲が不正です";
        return false;
    }
    Statement rows(db_,
        "SELECT "
        "SUM(CASE WHEN actual_label=0 AND score<?1 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN actual_label=0 AND score>=?1 AND score<?2 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN actual_label=0 AND score>=?2 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN actual_label=1 AND score<?1 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN actual_label=1 AND score>=?1 AND score<?2 THEN 1 ELSE 0 END),"
        "SUM(CASE WHEN actual_label=1 AND score>=?2 THEN 1 ELSE 0 END) "
        "FROM evaluation_results WHERE actual_label IS NOT NULL");
    if (!rows.ok()) {
        set_error(db_, error, "閾値シミュレーションSQLを準備できません");
        return false;
    }
    sqlite3_bind_int(rows.get(), 1, review_threshold);
    sqlite3_bind_int(rows.get(), 2, spam_threshold);
    if (sqlite3_step(rows.get()) != SQLITE_ROW) {
        set_error(db_, error, "閾値シミュレーション結果を読み込めません");
        return false;
    }
    const auto count = [&](int column) {
        return static_cast<std::size_t>(
            std::max<sqlite3_int64>(0, sqlite3_column_int64(rows.get(), column)));
    };
    metrics.ham_as_ham = count(0);
    metrics.ham_as_review = count(1);
    metrics.ham_as_spam = count(2);
    metrics.spam_as_ham = count(3);
    metrics.spam_as_review = count(4);
    metrics.spam_as_spam = count(5);
    return true;
}

bool SqliteStore::simulate_evaluation_rule_removal(
    std::vector<RuleCounterfactualMetrics>& metrics,
    int review_threshold, int spam_threshold, std::string* error) const {
    metrics.clear();
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    if (review_threshold < 0 || review_threshold > 99 ||
        spam_threshold <= review_threshold || spam_threshold > 100) {
        if (error) *error = "判定閾値の範囲が不正です";
        return false;
    }

    std::vector<std::string> candidates;
    Statement candidate_rows(db_,
        "SELECT r.rule_id FROM evaluation_rule_findings r "
        "JOIN evaluation_results e ON e.message_hash=r.message_hash "
        "WHERE e.actual_label=0 AND e.predicted_verdict=2 AND r.score>0 "
        "GROUP BY r.rule_id "
        "ORDER BY COUNT(*) DESC, r.rule_id ASC LIMIT 8");
    if (!candidate_rows.ok()) {
        set_error(db_, error, "ルール除外候補SQLを準備できません");
        return false;
    }
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(candidate_rows.get())) == SQLITE_ROW) {
        const auto* name = reinterpret_cast<const char*>(
            sqlite3_column_text(candidate_rows.get(), 0));
        if (name) candidates.emplace_back(name);
    }
    if (rc != SQLITE_DONE) {
        set_error(db_, error, "ルール除外候補を読み込めません");
        return false;
    }

    for (const auto& candidate : candidates) {
        RuleCounterfactualMetrics result;
        result.rule = candidate;
        Statement rows(db_,
            "SELECT e.actual_label,e.predicted_verdict,e.score,"
            "COALESCE(SUM(r.score),0),"
            "COALESCE(MAX(CASE WHEN r.rule_id=?1 THEN r.score ELSE 0 END),0),"
            "COUNT(r.rule_id) "
            "FROM evaluation_results e "
            "LEFT JOIN evaluation_rule_findings r ON r.message_hash=e.message_hash "
            "WHERE e.actual_label IS NOT NULL GROUP BY e.message_hash");
        if (!rows.ok()) {
            set_error(db_, error, "ルール除外シミュレーションSQLを準備できません");
            return false;
        }
        sqlite3_bind_text(rows.get(), 1, candidate.c_str(), -1, SQLITE_TRANSIENT);
        while ((rc = sqlite3_step(rows.get())) == SQLITE_ROW) {
            const int actual = sqlite3_column_int(rows.get(), 0);
            const int predicted = sqlite3_column_int(rows.get(), 1);
            const int stored_score = sqlite3_column_int(rows.get(), 2);
            const sqlite3_int64 raw_score = sqlite3_column_int64(rows.get(), 3);
            const int removed_score = sqlite3_column_int(rows.get(), 4);
            const sqlite3_int64 finding_count = sqlite3_column_int64(rows.get(), 5);
            if (finding_count <= 0 || (actual != 0 && actual != 1)) continue;

            // Do not infer a counterfactual from old/incomplete diagnostics or
            // rows whose verdict was overridden independently of the score.
            const int reconstructed = static_cast<int>(
                std::clamp<sqlite3_int64>(raw_score, 0, 100));
            const int baseline_verdict = stored_score >= spam_threshold ? 2 :
                stored_score >= review_threshold ? 1 : 0;
            if (reconstructed != stored_score || baseline_verdict != predicted) continue;

            ++result.eligible_samples;
            if (actual == 0 && predicted == 2) ++result.ham_spam_before;
            const auto adjusted_raw = raw_score - removed_score;
            const int adjusted_score = static_cast<int>(
                std::clamp<sqlite3_int64>(adjusted_raw, 0, 100));
            const int adjusted_verdict = adjusted_score >= spam_threshold ? 2 :
                adjusted_score >= review_threshold ? 1 : 0;
            if (actual == 0) {
                if (adjusted_verdict == 0) ++result.ham_as_ham;
                else if (adjusted_verdict == 1) ++result.ham_as_review;
                else ++result.ham_as_spam;
            } else {
                if (adjusted_verdict == 0) ++result.spam_as_ham;
                else if (adjusted_verdict == 1) ++result.spam_as_review;
                else ++result.spam_as_spam;
            }
        }
        if (rc != SQLITE_DONE) {
            set_error(db_, error, "ルール除外シミュレーション結果を読み込めません");
            return false;
        }
        metrics.push_back(std::move(result));
    }
    return true;
}


bool SqliteStore::simulate_evaluation_rule_reduction(
    RuleCounterfactualMetrics& metrics, const std::string& rule,
    int reduction_percent, int review_threshold, int spam_threshold,
    std::string* error) const {
    metrics = {};
    metrics.rule = rule;
    metrics.reduction_percent = reduction_percent;
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    if (rule.empty() || reduction_percent < 0 || reduction_percent > 100 ||
        review_threshold < 0 || review_threshold > 99 ||
        spam_threshold <= review_threshold || spam_threshold > 100) {
        if (error) *error = "ルールまたは判定閾値の指定が不正です";
        return false;
    }

    Statement rows(db_,
        "SELECT e.actual_label,e.predicted_verdict,e.score,"
        "COALESCE(SUM(r.score),0),"
        "COALESCE(MAX(CASE WHEN r.rule_id=?1 THEN r.score ELSE 0 END),0),"
        "COUNT(r.rule_id) "
        "FROM evaluation_results e "
        "LEFT JOIN evaluation_rule_findings r ON r.message_hash=e.message_hash "
        "WHERE e.actual_label IS NOT NULL GROUP BY e.message_hash");
    if (!rows.ok()) {
        set_error(db_, error, "段階的ルール削減シミュレーションSQLを準備できません");
        return false;
    }
    sqlite3_bind_text(rows.get(), 1, rule.c_str(), -1, SQLITE_TRANSIENT);
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(rows.get())) == SQLITE_ROW) {
        const int actual = sqlite3_column_int(rows.get(), 0);
        const int predicted = sqlite3_column_int(rows.get(), 1);
        const int stored_score = sqlite3_column_int(rows.get(), 2);
        const sqlite3_int64 raw_score = sqlite3_column_int64(rows.get(), 3);
        const int rule_score = sqlite3_column_int(rows.get(), 4);
        const sqlite3_int64 finding_count = sqlite3_column_int64(rows.get(), 5);
        if (finding_count <= 0 || (actual != 0 && actual != 1)) continue;

        // Only reconstructable score-based verdicts are eligible. This excludes
        // forced verdicts and older/incomplete diagnostics from counterfactuals.
        const int reconstructed = static_cast<int>(
            std::clamp<sqlite3_int64>(raw_score, 0, 100));
        const int baseline_verdict = stored_score >= spam_threshold ? 2 :
            stored_score >= review_threshold ? 1 : 0;
        if (reconstructed != stored_score || baseline_verdict != predicted) continue;

        ++metrics.eligible_samples;
        if (actual == 0 && predicted == 2) ++metrics.ham_spam_before;

        const int reduced_points = static_cast<int>(
            (static_cast<sqlite3_int64>(rule_score) * reduction_percent) / 100);
        const auto adjusted_raw = raw_score - reduced_points;
        const int adjusted_score = static_cast<int>(
            std::clamp<sqlite3_int64>(adjusted_raw, 0, 100));
        const int adjusted_verdict = adjusted_score >= spam_threshold ? 2 :
            adjusted_score >= review_threshold ? 1 : 0;
        if (actual == 0) {
            if (adjusted_verdict == 0) ++metrics.ham_as_ham;
            else if (adjusted_verdict == 1) ++metrics.ham_as_review;
            else ++metrics.ham_as_spam;
        } else {
            if (adjusted_verdict == 0) ++metrics.spam_as_ham;
            else if (adjusted_verdict == 1) ++metrics.spam_as_review;
            else ++metrics.spam_as_spam;
        }
    }
    if (rc != SQLITE_DONE) {
        set_error(db_, error, "段階的ルール削減シミュレーション結果を読み込めません");
        return false;
    }
    return true;
}

bool SqliteStore::load_model(BayesianModel& model, std::string* error) const {
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    std::size_t spam = 0, ham = 0;
    Statement meta(db_, "SELECT key,value FROM meta WHERE key IN ('spam_samples','ham_samples')");
    if (!meta.ok()) {
        set_error(db_, error, "学習件数SQLを準備できません");
        return false;
    }
    int rc;
    while ((rc = sqlite3_step(meta.get())) == SQLITE_ROW) {
        const auto* key = reinterpret_cast<const char*>(sqlite3_column_text(meta.get(), 0));
        const auto value = static_cast<std::size_t>(std::max<sqlite3_int64>(0, sqlite3_column_int64(meta.get(), 1)));
        if (key && std::string(key) == "spam_samples") spam = value;
        else if (key && std::string(key) == "ham_samples") ham = value;
    }
    if (rc != SQLITE_DONE) {
        set_error(db_, error, "学習件数を読み込めません");
        return false;
    }

    std::vector<BayesianModel::TokenCount> counts;
    Statement words(db_, "SELECT token,spam_docs,ham_docs FROM token_stats "
                          "ORDER BY (spam_docs+ham_docs) DESC, token ASC LIMIT ?1");
    if (!words.ok()) {
        set_error(db_, error, "単語統計SQLを準備できません");
        return false;
    }
    sqlite3_bind_int64(words.get(), 1, static_cast<sqlite3_int64>(model.max_vocabulary()));
    while ((rc = sqlite3_step(words.get())) == SQLITE_ROW) {
        const auto* token = reinterpret_cast<const char*>(sqlite3_column_text(words.get(), 0));
        if (!token) continue;
        counts.push_back({token,
            static_cast<std::size_t>(std::max<sqlite3_int64>(0, sqlite3_column_int64(words.get(), 1))),
            static_cast<std::size_t>(std::max<sqlite3_int64>(0, sqlite3_column_int64(words.get(), 2)))});
    }
    if (rc != SQLITE_DONE) {
        set_error(db_, error, "単語統計を読み込めません");
        return false;
    }
    model.restore(spam, ham, counts);
    return true;
}

bool SqliteStore::get_stats(StoreStats& stats, std::string* error) const {
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }
    stats = {};
    Statement meta(db_, "SELECT key,value FROM meta WHERE key IN ('spam_samples','ham_samples')");
    if (!meta.ok()) { set_error(db_, error, "統計SQLを準備できません"); return false; }
    int rc;
    while ((rc = sqlite3_step(meta.get())) == SQLITE_ROW) {
        const auto* key = reinterpret_cast<const char*>(sqlite3_column_text(meta.get(), 0));
        const auto value = static_cast<std::size_t>(std::max<sqlite3_int64>(0, sqlite3_column_int64(meta.get(), 1)));
        if (key && std::string(key) == "spam_samples") stats.spam_samples = value;
        else if (key && std::string(key) == "ham_samples") stats.ham_samples = value;
    }
    if (rc != SQLITE_DONE) { set_error(db_, error, "学習件数を取得できません"); return false; }

    Statement counts(db_, "SELECT (SELECT count(*) FROM token_stats),"
                          "(SELECT count(*) FROM training_receipts)");
    if (!counts.ok() || sqlite3_step(counts.get()) != SQLITE_ROW) {
        set_error(db_, error, "DB統計を取得できません");
        return false;
    }
    stats.vocabulary_size = static_cast<std::size_t>(sqlite3_column_int64(counts.get(), 0));
    stats.training_receipts = static_cast<std::size_t>(sqlite3_column_int64(counts.get(), 1));
    // Include WAL/SHM sidecars: page_count alone omits live WAL growth.
    std::error_code size_error;
    const auto db_file = std::filesystem::u8path(database_path_);
    const auto add_file_size = [&stats, &size_error](const std::filesystem::path& path) {
        size_error.clear();
        if (std::filesystem::exists(path, size_error) && !size_error) {
            const auto bytes = std::filesystem::file_size(path, size_error);
            if (!size_error) stats.database_bytes += static_cast<std::uint64_t>(bytes);
        }
    };
    add_file_size(db_file);
    add_file_size(std::filesystem::u8path(database_path_ + "-wal"));
    add_file_size(std::filesystem::u8path(database_path_ + "-shm"));
    if (size_error) {
        if (error) *error = size_error.message();
        return false;
    }
    return true;
}

bool SqliteStore::get_bayes_probability_metrics(
    BayesProbabilityMetrics& metrics, std::string* error) const {
    if (!db_) {
        if (error) *error = "データベースが開かれていません";
        return false;
    }

    metrics = {};
    Statement rows(db_,
        "SELECT actual_label,bayes_probability,bayes_corr_probability "
        "FROM evaluation_results "
        "WHERE actual_label IS NOT NULL AND bayes_corr_probability IS NOT NULL");
    if (!rows.ok()) {
        set_error(db_, error, "Bayes比較評価SQLを準備できません");
        return false;
    }

    constexpr double epsilon = 1e-6;
    double current_brier = 0.0;
    double correlation_brier = 0.0;
    double current_log_loss = 0.0;
    double correlation_log_loss = 0.0;
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(rows.get())) == SQLITE_ROW) {
        const int actual = sqlite3_column_int(rows.get(), 0);
        const double current = sqlite3_column_double(rows.get(), 1);
        const double correlation = sqlite3_column_double(rows.get(), 2);
        if ((actual != 0 && actual != 1) ||
            !std::isfinite(current) || current < 0.0 || current > 1.0 ||
            !std::isfinite(correlation) || correlation < 0.0 || correlation > 1.0) {
            if (error) *error = "評価DBに不正なBayes確率または正解ラベルがあります";
            return false;
        }

        const double target = actual == 1 ? 1.0 : 0.0;
        const double current_delta = current - target;
        const double correlation_delta = correlation - target;
        current_brier += current_delta * current_delta;
        correlation_brier += correlation_delta * correlation_delta;

        const double current_clamped = std::clamp(current, epsilon, 1.0 - epsilon);
        const double correlation_clamped = std::clamp(correlation, epsilon, 1.0 - epsilon);
        current_log_loss -= target * std::log(current_clamped) +
            (1.0 - target) * std::log(1.0 - current_clamped);
        correlation_log_loss -= target * std::log(correlation_clamped) +
            (1.0 - target) * std::log(1.0 - correlation_clamped);

        ++metrics.samples;
        if (actual == 1) ++metrics.spam_samples;
        else ++metrics.ham_samples;
    }
    if (rc != SQLITE_DONE) {
        set_error(db_, error, "Bayes比較評価データを読み込めません");
        return false;
    }

    if (metrics.samples != 0) {
        const double divisor = static_cast<double>(metrics.samples);
        metrics.current_brier_score = current_brier / divisor;
        metrics.correlation_brier_score = correlation_brier / divisor;
        metrics.current_log_loss = current_log_loss / divisor;
        metrics.correlation_log_loss = correlation_log_loss / divisor;
    }
    return true;
}


namespace {
bool normalize_local_list_value(LocalListType type, const std::string& input,
                                std::string& output, std::string* error) {
    if (static_cast<int>(type) < 0 || static_cast<int>(type) > 4) {
        if (error) *error = "ローカルリスト種別が不正です";
        return false;
    }
    auto first = input.find_first_not_of(" \t\r\n");
    auto last = input.find_last_not_of(" \t\r\n");
    if (first == std::string::npos) {
        if (error) *error = "登録値が空です";
        return false;
    }
    output = input.substr(first, last - first + 1);
    if (output.size() > 255) {
        if (error) *error = "登録値は255バイト以内にしてください";
        return false;
    }
    std::transform(output.begin(), output.end(), output.begin(),
        [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
    if (output.find_first_of(" \t\r\n") != std::string::npos ||
        output.find('@') != std::string::npos &&
            (type == LocalListType::TrustedDomain || type == LocalListType::BlockedDomain ||
             type == LocalListType::MaliciousUrlDomain)) {
        if (error) *error = "登録値の形式が不正です";
        return false;
    }
    return true;
}
} // namespace

bool SqliteStore::add_local_list_entry(LocalListType type, const std::string& value,
                                       const std::string& note, std::string* error) {
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    std::string normalized;
    if (!normalize_local_list_value(type, value, normalized, error)) return false;
    if (note.size() > 512) { if (error) *error = "メモは512バイト以内にしてください"; return false; }
    Statement stmt(db_, "INSERT INTO local_lists(list_type,value,note,created_utc) VALUES(?1,?2,?3,?4) "
                        "ON CONFLICT(list_type,value) DO UPDATE SET note=excluded.note");
    if (!stmt.ok()) { set_error(db_, error, "ローカルリスト登録SQLを準備できません"); return false; }
    sqlite3_bind_int(stmt.get(), 1, static_cast<int>(type));
    sqlite3_bind_text(stmt.get(), 2, normalized.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt.get(), 3, note.c_str(), static_cast<int>(note.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt.get(), 4, now_utc());
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        set_error(db_, error, "ローカルリストに登録できません"); return false;
    }
    return true;
}

bool SqliteStore::remove_local_list_entry(LocalListType type, const std::string& value,
                                          std::string* error) {
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    std::string normalized;
    if (!normalize_local_list_value(type, value, normalized, error)) return false;
    Statement stmt(db_, "DELETE FROM local_lists WHERE list_type=?1 AND value=?2");
    if (!stmt.ok()) { set_error(db_, error, "ローカルリスト削除SQLを準備できません"); return false; }
    sqlite3_bind_int(stmt.get(), 1, static_cast<int>(type));
    sqlite3_bind_text(stmt.get(), 2, normalized.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        set_error(db_, error, "ローカルリストから削除できません"); return false;
    }
    return true;
}

bool SqliteStore::has_local_list_entry(LocalListType type, const std::string& value,
                                       bool& found, std::string* error) const {
    found = false;
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    std::string normalized;
    if (!normalize_local_list_value(type, value, normalized, error)) return false;
    Statement stmt(db_, "SELECT 1 FROM local_lists WHERE list_type=?1 AND value=?2 LIMIT 1");
    if (!stmt.ok()) { set_error(db_, error, "ローカルリスト照合SQLを準備できません"); return false; }
    sqlite3_bind_int(stmt.get(), 1, static_cast<int>(type));
    sqlite3_bind_text(stmt.get(), 2, normalized.c_str(), -1, SQLITE_TRANSIENT);
    const int rc = sqlite3_step(stmt.get());
    if (rc == SQLITE_ROW) { found = true; return true; }
    if (rc == SQLITE_DONE) return true;
    set_error(db_, error, "ローカルリストを照合できません");
    return false;
}

bool SqliteStore::get_local_list_entries(std::vector<LocalListEntry>& entries,
                                         std::string* error) const {
    entries.clear();
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    Statement stmt(db_, "SELECT list_type,value,note,created_utc FROM local_lists ORDER BY list_type,value");
    if (!stmt.ok()) { set_error(db_, error, "ローカルリスト一覧SQLを準備できません"); return false; }
    int rc = SQLITE_OK;
    while ((rc = sqlite3_step(stmt.get())) == SQLITE_ROW) {
        LocalListEntry entry;
        entry.type = static_cast<LocalListType>(sqlite3_column_int(stmt.get(), 0));
        const auto* value = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 1));
        const auto* note = reinterpret_cast<const char*>(sqlite3_column_text(stmt.get(), 2));
        entry.value = value ? value : "";
        entry.note = note ? note : "";
        entry.created_utc = sqlite3_column_int64(stmt.get(), 3);
        entries.push_back(std::move(entry));
    }
    if (rc != SQLITE_DONE) { set_error(db_, error, "ローカルリストを読み込めません"); return false; }
    return true;
}

bool SqliteStore::compact(std::size_t max_vocabulary,
                          std::size_t min_total_frequency,
                          int receipt_retention_days,
                          std::string* error) {
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    if (receipt_retention_days < 0) {
        if (error) *error = "履歴保持日数は0以上を指定してください";
        return false;
    }

    // Keep one immediately preceding snapshot; never prune without a recoverable copy.
    if (!backup_to(database_path_ + ".precompact.bak", error)) return false;

    {
        if (!begin(db_, error)) return false;

        Statement rare(db_, "DELETE FROM token_stats WHERE (spam_docs+ham_docs) < ?1");
        if (!rare.ok()) { set_error(db_, error, "低頻度語削除SQLを準備できません"); rollback(db_); return false; }
        const auto min_frequency = std::min<std::size_t>(min_total_frequency,
            static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()));
        sqlite3_bind_int64(rare.get(), 1, static_cast<sqlite3_int64>(min_frequency));
        if (sqlite3_step(rare.get()) != SQLITE_DONE) { set_error(db_, error, "低頻度語を削除できません"); rollback(db_); return false; }

        Statement excess(db_,
            "DELETE FROM token_stats WHERE token NOT IN ("
            " SELECT token FROM token_stats ORDER BY (spam_docs+ham_docs) DESC, token ASC LIMIT ?1)");
        if (!excess.ok()) { set_error(db_, error, "語彙上限SQLを準備できません"); rollback(db_); return false; }
        const auto capped = std::min<std::size_t>(max_vocabulary,
            static_cast<std::size_t>(std::numeric_limits<sqlite3_int64>::max()));
        sqlite3_bind_int64(excess.get(), 1, static_cast<sqlite3_int64>(std::max<std::size_t>(1, capped)));
        if (sqlite3_step(excess.get()) != SQLITE_DONE) { set_error(db_, error, "語彙を整理できません"); rollback(db_); return false; }

        if (receipt_retention_days > 0) {
            Statement receipts(db_, "DELETE FROM training_receipts WHERE trained_utc < ?1");
            if (!receipts.ok()) { set_error(db_, error, "履歴整理SQLを準備できません"); rollback(db_); return false; }
            const auto cutoff = now_utc() - static_cast<std::int64_t>(receipt_retention_days) * 86400;
            sqlite3_bind_int64(receipts.get(), 1, cutoff);
            if (sqlite3_step(receipts.get()) != SQLITE_DONE) { set_error(db_, error, "古い履歴を整理できません"); rollback(db_); return false; }
        }
        if (!exec(db_, "COMMIT", error)) { rollback(db_); return false; }
    }

    // Finalize all write statements before checkpointing and rebuilding the database.
    if (!exec(db_, "PRAGMA wal_checkpoint(TRUNCATE)", error)) return false;
    if (!exec(db_, "VACUUM", error)) return false;
    return true;
}

bool SqliteStore::integrity_check(std::string& result, std::string* error) const {
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    Statement check(db_, "PRAGMA integrity_check");
    if (!check.ok() || sqlite3_step(check.get()) != SQLITE_ROW) {
        set_error(db_, error, "整合性チェックを実行できません");
        return false;
    }
    const auto* value = reinterpret_cast<const char*>(sqlite3_column_text(check.get(), 0));
    result = value ? value : "";
    return result == "ok";
}

bool SqliteStore::backup_to(const std::string& destination_path, std::string* error) const {
    if (!db_) { if (error) *error = "データベースが開かれていません"; return false; }
    if (destination_path.empty() || destination_path == database_path_) {
        if (error) *error = "バックアップ先には別のファイルを指定してください";
        return false;
    }
    try {
        const auto parent = std::filesystem::u8path(destination_path).parent_path();
        if (!parent.empty()) std::filesystem::create_directories(parent);
    } catch (const std::exception& ex) {
        if (error) *error = ex.what();
        return false;
    }
    sqlite3* destination = nullptr;
    const int open_rc = sqlite3_open_v2(destination_path.c_str(), &destination,
        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, nullptr);
    if (open_rc != SQLITE_OK) {
        if (error) *error = destination ? sqlite3_errmsg(destination) : "バックアップ先を開けません";
        if (destination) sqlite3_close_v2(destination);
        return false;
    }
    sqlite3_backup* backup = sqlite3_backup_init(destination, "main", db_, "main");
    if (!backup) {
        if (error) *error = sqlite3_errmsg(destination);
        sqlite3_close_v2(destination);
        return false;
    }
    int rc;
    do {
        rc = sqlite3_backup_step(backup, -1);
        if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) sqlite3_sleep(25);
    } while (rc == SQLITE_BUSY || rc == SQLITE_LOCKED);
    const int finish_rc = sqlite3_backup_finish(backup);
    const bool ok = rc == SQLITE_DONE && finish_rc == SQLITE_OK;
    if (!ok && error) *error = sqlite3_errmsg(destination);
    sqlite3_close_v2(destination);
    return ok;
}



} // namespace beckyas
