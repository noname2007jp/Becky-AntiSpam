#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "ai_client.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <vector>

namespace beckyas::ai {
namespace {

constexpr std::uint32_t kMaxSubjectBytes = 64u * 1024u;
constexpr std::uint32_t kMaxBodyBytes = 1024u * 1024u;

void set_error(std::string* error, const char* value) {
    if (error) *error = value;
}

bool transfer(HANDLE pipe, bool writing, void* data, DWORD bytes,
              std::chrono::milliseconds timeout) {
    auto* cursor = static_cast<unsigned char*>(data);
    const auto deadline = GetTickCount64() +
        static_cast<ULONGLONG>((std::max)(timeout.count(), static_cast<long long>(1)));
    DWORD offset = 0;
    while (offset < bytes) {
        OVERLAPPED overlapped{};
        overlapped.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!overlapped.hEvent) return false;
        DWORD transferred = 0;
        const DWORD chunk = bytes - offset;
        const BOOL immediate = writing
            ? WriteFile(pipe, cursor + offset, chunk, &transferred, &overlapped)
            : ReadFile(pipe, cursor + offset, chunk, &transferred, &overlapped);
        if (!immediate) {
            const DWORD error = GetLastError();
            if (error != ERROR_IO_PENDING) {
                CloseHandle(overlapped.hEvent);
                return false;
            }
            const ULONGLONG now = GetTickCount64();
            const DWORD remaining = now >= deadline ? 0 :
                static_cast<DWORD>((std::min)(deadline - now,
                    static_cast<ULONGLONG>(MAXDWORD - 1)));
            const DWORD wait = WaitForSingleObject(overlapped.hEvent, remaining);
            if (wait != WAIT_OBJECT_0 ||
                !GetOverlappedResult(pipe, &overlapped, &transferred, FALSE)) {
                CancelIoEx(pipe, &overlapped);
                WaitForSingleObject(overlapped.hEvent, INFINITE);
                CloseHandle(overlapped.hEvent);
                return false;
            }
        }
        CloseHandle(overlapped.hEvent);
        if (transferred == 0) return false;
        offset += transferred;
    }
    return true;
}

bool exchange(const std::vector<unsigned char>& payload, Command command,
              std::chrono::milliseconds timeout, ResponseHeader& response,
              std::vector<unsigned char>& response_payload, std::string* error) {
    if (payload.size() > kMaxFrameBytes) {
        set_error(error, "AI request exceeds protocol frame limit");
        return false;
    }
    const ULONGLONG start = GetTickCount64();
    const DWORD wait_ms = static_cast<DWORD>((std::clamp)(
        timeout.count(), static_cast<long long>(1), static_cast<long long>(MAXDWORD - 1)));
    if (!WaitNamedPipeW(kDefaultPipeName, wait_ms)) {
        set_error(error, "AI worker pipe is unavailable");
        return false;
    }
    HANDLE pipe = CreateFileW(kDefaultPipeName, GENERIC_READ | GENERIC_WRITE, 0,
        nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr);
    if (pipe == INVALID_HANDLE_VALUE) {
        set_error(error, "Unable to connect to AI worker");
        return false;
    }

    const RequestHeader request{kProtocolMagic, kProtocolVersion,
        static_cast<std::uint16_t>(command), static_cast<std::uint32_t>(payload.size())};
    bool ok = transfer(pipe, true, const_cast<RequestHeader*>(&request),
                       sizeof(request), timeout) &&
        (payload.empty() || transfer(pipe, true,
            const_cast<unsigned char*>(payload.data()),
            static_cast<DWORD>(payload.size()), timeout)) &&
        transfer(pipe, false, &response, sizeof(response), timeout);
    if (ok && (response.magic != kProtocolMagic ||
        response.version != kProtocolVersion ||
        response.payload_bytes > kMaxFrameBytes)) {
        set_error(error, "Invalid AI worker response header");
        ok = false;
    }
    if (ok && response.payload_bytes != 0) {
        response_payload.resize(response.payload_bytes);
        ok = transfer(pipe, false, response_payload.data(),
                      response.payload_bytes, timeout);
    }
    CloseHandle(pipe);
    if (!ok && error && error->empty()) set_error(error, "AI worker I/O failed or timed out");
    (void)start;
    return ok;
}

} // namespace

Client::Client(std::chrono::milliseconds timeout) : timeout_(timeout) {}

bool Client::ping(Status& status, std::string* error) const {
    ResponseHeader response{};
    std::vector<unsigned char> body;
    if (!exchange({}, Command::Ping, timeout_, response, body, error)) return false;
    status = static_cast<Status>(response.status);
    if (!body.empty()) {
        set_error(error, "Unexpected payload in AI ping response");
        return false;
    }
    return true;
}

bool Client::shutdown(std::string* error) const {
    ResponseHeader response{};
    std::vector<unsigned char> body;
    if (!exchange({}, Command::Shutdown, timeout_, response, body, error)) return false;
    if (response.status != static_cast<std::uint16_t>(Status::Ok) || !body.empty()) {
        set_error(error, "AI worker rejected shutdown request");
        return false;
    }
    return true;
}

bool Client::classify(const std::string& subject_utf8,
                      const std::string& body_utf8,
                      Classification& result,
                      std::string* error) const {
    if (subject_utf8.size() > kMaxSubjectBytes || body_utf8.size() > kMaxBodyBytes ||
        subject_utf8.size() + body_utf8.size() + sizeof(ClassifyPayloadHeader) > kMaxFrameBytes) {
        set_error(error, "AI input exceeds configured size limit");
        return false;
    }
    ClassifyPayloadHeader lengths{
        static_cast<std::uint32_t>(subject_utf8.size()),
        static_cast<std::uint32_t>(body_utf8.size())
    };
    std::vector<unsigned char> payload(sizeof(lengths) + subject_utf8.size() + body_utf8.size());
    std::memcpy(payload.data(), &lengths, sizeof(lengths));
    std::memcpy(payload.data() + sizeof(lengths), subject_utf8.data(), subject_utf8.size());
    std::memcpy(payload.data() + sizeof(lengths) + subject_utf8.size(),
                body_utf8.data(), body_utf8.size());

    ResponseHeader response{};
    std::vector<unsigned char> response_body;
    if (!exchange(payload, Command::Classify, timeout_, response, response_body, error))
        return false;
    result.status = static_cast<Status>(response.status);
    if (!response_body.empty()) {
        set_error(error, "Unexpected classification response payload");
        return false;
    }
    return true;
}

} // namespace beckyas::ai
