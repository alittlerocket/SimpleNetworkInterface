#ifndef ADDRESS_HPP
#define ADDRESS_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

struct MacAddress : std::array<uint8_t, 6>
{
    // "aa:bb:cc:00:11:22"
    std::string to_string() const;

    struct Hash
    {
        // A MAC is 6 bytes, so it packs losslessly into a uint64_t.
        size_t operator()(const MacAddress& mac) const noexcept
        {
            uint64_t v = 0;
            for (uint8_t b : mac) v = (v << 8) | b;
            return std::hash<uint64_t>{}(v);
        }
    };
};

// network order, as on the wire
struct Ipv4Address : std::array<uint8_t, 4>
{
    // "192.168.1.5"
    std::string to_string() const;

    struct Hash
    {
        // 4 bytes pack losslessly into a uint32_t.
        size_t operator()(const Ipv4Address& ip) const noexcept
        {
            uint32_t v = 0;
            for (uint8_t b : ip) v = (v << 8) | b;
            return std::hash<uint32_t>{}(v);
        }
    };
};

struct Ipv6Address : std::array<uint8_t, 16>
{
    // "fe80:0:0:0:..." (not compressed)
    std::string to_string() const;

    struct Hash
    {
        // 16 bytes don't fit in one integer: hash each 8-byte half and combine them.
        size_t operator()(const Ipv6Address& ip) const noexcept
        {
            uint64_t hi = 0, lo = 0;
            for (size_t i = 0; i < 8; ++i)  hi = (hi << 8) | ip[i];
            for (size_t i = 8; i < 16; ++i) lo = (lo << 8) | ip[i];

            size_t h = std::hash<uint64_t>{}(hi);
            h ^= std::hash<uint64_t>{}(lo) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
            return h;
        }
    };
};

// Protocol constants
inline constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
inline constexpr uint16_t ETHERTYPE_ARP  = 0x0806;
inline constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
inline constexpr uint16_t ETHERTYPE_IPV6 = 0x86DD;

inline constexpr uint8_t IP_PROTO_ICMP   = 1;
inline constexpr uint8_t IP_PROTO_TCP    = 6;
inline constexpr uint8_t IP_PROTO_UDP    = 17;
inline constexpr uint8_t IP_PROTO_ICMPV6 = 58;

// Minimum header sizes in bytes (used for bounds checks while parsing)
inline constexpr size_t ETHERNET_HEADER_SIZE = 14;
inline constexpr size_t VLAN_TAG_SIZE        = 4;
inline constexpr size_t ARP_IPV4_SIZE        = 28;
inline constexpr size_t IPV4_MIN_HEADER_SIZE = 20;
inline constexpr size_t IPV6_HEADER_SIZE     = 40;
inline constexpr size_t TCP_MIN_HEADER_SIZE  = 20;
inline constexpr size_t UDP_HEADER_SIZE      = 8;
inline constexpr size_t ICMP_MIN_HEADER_SIZE = 8;

#endif