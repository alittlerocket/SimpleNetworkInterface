#ifndef ADDRESS_HPP
#define ADDRESS_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>

#include <Constants.hpp>

// How a frame was delivered, decided by its destination MAC.
enum class Delivery : uint8_t
{
    Unicast,    // one device
    Multicast,  // devices subscribed to a group (01:00:5e:.., 33:33:..)
    Broadcast,  // every device (ff:ff:ff:ff:ff:ff)
    Count,      // number of values above, for sizing arrays
};

struct MacAddress : std::array<uint8_t, MAC_SIZE>
{
    // "aa:bb:cc:00:11:22"
    std::string to_string() const;

    // Unicast if the I/G bit is clear; broadcast if all bytes are 0xFF; else multicast.
    Delivery delivery() const;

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
struct Ipv4Address : std::array<uint8_t, IPV4_ADDR_SIZE>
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

struct Ipv6Address : std::array<uint8_t, IPV6_ADDR_SIZE>
{
    // "fe80:0:0:0:..." (not compressed)
    std::string to_string() const;

    struct Hash
    {
        // 16 bytes don't fit in one integer: hash each 8-byte half and combine them.
        size_t operator()(const Ipv6Address& ip) const noexcept
        {
            uint64_t hi = 0, lo = 0;
            constexpr size_t half = IPV6_ADDR_SIZE / 2;
            for (size_t i = 0; i < half; ++i)             hi = (hi << 8) | ip[i];
            for (size_t i = half; i < IPV6_ADDR_SIZE; ++i) lo = (lo << 8) | ip[i];

            size_t h = std::hash<uint64_t>{}(hi);
            h ^= std::hash<uint64_t>{}(lo) + GOLDEN_RATIO_64 + (h << 6) + (h >> 2);
            return h;
        }
    };
};


#endif