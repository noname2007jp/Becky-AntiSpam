#pragma once

#include "message_parser.hpp"

#include <string>

namespace beckyas {

// Returns the public IPv4 peer from the Received field added by an explicitly
// trusted receiving MTA. The configured by-host must match exactly.
std::string extract_trusted_received_ipv4(
    const std::vector<HeaderField>& headers,
    const std::string& trusted_by_host);

} // namespace beckyas
