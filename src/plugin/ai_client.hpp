#pragma once

#include "ai_protocol.hpp"

#include <chrono>
#include <cstdint>
#include <string>

namespace beckyas::ai {

struct Classification {
    Status status = Status::InternalError;
    std::uint32_t inference_milliseconds = 0;
    std::string model_id;
};

// Client for the local x64 worker. This layer never starts a process and never
// changes the caller's verdict; callers may safely fall back when unavailable.
class Client {
public:
    explicit Client(std::chrono::milliseconds timeout = std::chrono::milliseconds(500));
    bool ping(Status& status, std::string* error = nullptr) const;
    bool shutdown(std::string* error = nullptr) const;
    bool classify(const std::string& subject_utf8,
                  const std::string& body_utf8,
                  Classification& result,
                  std::string* error = nullptr) const;
private:
    std::chrono::milliseconds timeout_;
};

} // namespace beckyas::ai
