#pragma once

#include "antispam.hpp"
#include "message_parser.hpp"
#include "received_ip.hpp"
#include "sqlite_store.hpp"

#include <string>

namespace beckyas {

// Connects raw-message parsing, local classification and persistent user training.
// It never moves or deletes mail and never performs network access.
class MailPipeline {
public:
    explicit MailPipeline(SqliteStore& store,
                          Settings settings = {},
                          ParseLimits limits = {});

    bool initialize(std::string* error = nullptr);
    bool analyze(const std::string& raw_message,
                 ParsedMail& parsed,
                 Result& result,
                 std::string* error = nullptr);

    // Parses and hashes the exact raw message, then stores only classifier tokens
    // and the SHA-256 receipt. The message body/header are not persisted.
    TrainStatus train(const std::string& raw_message,
                      bool spam,
                      ParsedMail* parsed = nullptr,
                      std::string* error = nullptr);

    const BayesianModel& model() const noexcept { return model_; }
    const std::string& trusted_received_peer_ip() const noexcept { return received_peer_ip_; }

private:
    SqliteStore& store_;
    MessageParser parser_;
    Settings settings_;
    Filter filter_;
    BayesianModel model_;
    bool initialized_ = false;
    std::string received_peer_ip_;
};

} // namespace beckyas
