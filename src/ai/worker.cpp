#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include "ai_protocol.hpp"

#include <cstdint>
#include <cstring>
#include <vector>

namespace {

constexpr std::uint32_t kMaxSubjectBytes = 64u * 1024u;
constexpr std::uint32_t kMaxBodyBytes = 1024u * 1024u;

bool read_exact(HANDLE pipe, void* buffer, DWORD bytes) {
    auto* out = static_cast<unsigned char*>(buffer);
    DWORD done = 0;
    while (done < bytes) {
        DWORD received = 0;
        if (!ReadFile(pipe, out + done, bytes - done, &received, nullptr) || received == 0)
            return false;
        done += received;
    }
    return true;
}

bool write_exact(HANDLE pipe, const void* buffer, DWORD bytes) {
    const auto* input = static_cast<const unsigned char*>(buffer);
    DWORD done = 0;
    while (done < bytes) {
        DWORD sent = 0;
        if (!WriteFile(pipe, input + done, bytes - done, &sent, nullptr) || sent == 0)
            return false;
        done += sent;
    }
    return true;
}

bool send_response(HANDLE pipe, beckyas::ai::Status status) {
    const beckyas::ai::ResponseHeader response{
        beckyas::ai::kProtocolMagic,
        beckyas::ai::kProtocolVersion,
        static_cast<std::uint16_t>(status),
        0
    };
    return write_exact(pipe, &response, sizeof(response));
}

bool valid_utf8(const unsigned char* data, std::size_t size) {
    std::size_t i = 0;
    while (i < size) {
        const unsigned char c = data[i++];
        if (c <= 0x7f) continue;
        std::uint32_t code = 0;
        std::size_t continuation = 0;
        if (c >= 0xc2 && c <= 0xdf) { code = c & 0x1f; continuation = 1; }
        else if (c >= 0xe0 && c <= 0xef) { code = c & 0x0f; continuation = 2; }
        else if (c >= 0xf0 && c <= 0xf4) { code = c & 0x07; continuation = 3; }
        else return false;
        if (i + continuation > size) return false;
        for (std::size_t n = 0; n < continuation; ++n) {
            const unsigned char next = data[i++];
            if ((next & 0xc0) != 0x80) return false;
            code = (code << 6) | (next & 0x3f);
        }
        if ((continuation == 1 && code < 0x80) ||
            (continuation == 2 && code < 0x800) ||
            (continuation == 3 && code < 0x10000) ||
            (code >= 0xd800 && code <= 0xdfff) || code > 0x10ffff)
            return false;
    }
    return true;
}

bool handle_client(HANDLE pipe, bool& shutdown_requested) {
    using namespace beckyas::ai;
    RequestHeader request{};
    if (!read_exact(pipe, &request, sizeof(request))) return false;

    if (request.magic != kProtocolMagic ||
        request.version != kProtocolVersion ||
        request.payload_bytes > kMaxFrameBytes) {
        send_response(pipe, Status::InvalidRequest);
        return false;
    }

    std::vector<unsigned char> payload(request.payload_bytes);
    if (!payload.empty() &&
        !read_exact(pipe, payload.data(), static_cast<DWORD>(payload.size()))) return false;

    switch (static_cast<Command>(request.command)) {
    case Command::Ping:
        return send_response(pipe, request.payload_bytes == 0
            ? Status::Ok : Status::InvalidRequest);
    case Command::Classify: {
        if (payload.size() < sizeof(ClassifyPayloadHeader)) {
            return send_response(pipe, Status::InvalidRequest);
        }
        ClassifyPayloadHeader lengths{};
        std::memcpy(&lengths, payload.data(), sizeof(lengths));
        const std::uint64_t expected = sizeof(lengths) +
            static_cast<std::uint64_t>(lengths.subject_bytes) + lengths.body_bytes;
        if (expected != payload.size() ||
            lengths.subject_bytes > kMaxSubjectBytes ||
            lengths.body_bytes > kMaxBodyBytes) {
            return send_response(pipe, Status::InvalidRequest);
        }
        const auto* text = payload.data() + sizeof(lengths);
        if (!valid_utf8(text, lengths.subject_bytes) ||
            !valid_utf8(text + lengths.subject_bytes, lengths.body_bytes)) {
            return send_response(pipe, Status::InvalidRequest);
        }

        // No production model is packaged yet. Keep the protocol operational,
        // but never fabricate a classification while the model is unavailable.
        return send_response(pipe, Status::ModelNotReady);
    }
    case Command::Shutdown:
        if (request.payload_bytes != 0)
            return send_response(pipe, Status::InvalidRequest);
        shutdown_requested = true;
        return send_response(pipe, Status::Ok);
    default:
        return send_response(pipe, Status::InvalidRequest);
    }
}

} // namespace

int wmain() {
    using namespace beckyas::ai;
    bool shutdown_requested = false;
    while (!shutdown_requested) {
        HANDLE pipe = CreateNamedPipeW(
            kDefaultPipeName,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1, 64 * 1024, 64 * 1024, 1000, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) return 2;

        const BOOL connected = ConnectNamedPipe(pipe, nullptr)
            ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            handle_client(pipe, shutdown_requested);
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }
        CloseHandle(pipe);
    }
    return 0;
}
