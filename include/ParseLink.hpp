#include <cstdint>
#include <optional>

struct LinkResult {
    uint16_t ethertype; // 0x0800 = IPv4, 0x86DD = IPv6
    size_t payload_offset; // bytes to skip to reach the IP header
};

enum class LinkType { Ethernet, LinuxSll, Unknown };

std::optional<LinkResult> parse_link_layer(
    LinkType type, const uint8_t* data, size_t len
);