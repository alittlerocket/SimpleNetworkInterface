#ifndef DEVICE_HPP
#define DEVICE_HPP

#include "Address.hpp"
#include <cstdint>
#include <sys/time.h>
#include <unordered_map>

struct TrafficCounters
{
    uint64_t packets = 0;
    uint64_t bytes   = 0;

    void add(uint32_t wire_length)
    {
        ++packets;
        bytes += wire_length;
    }
};

// Only what the capture observes. User-chosen data (labels, groups) lives in the database.
struct Device
{
    MacAddress mac{};

    // capture timestamps (seconds + microseconds) of when it was first seen / last seen
    timeval first_seen{}, last_seen{};

    // Lifetime totals. "sent" is counted by source MAC, "received" by destination MAC.
    TrafficCounters sent{}, received{};

    // Totals since the last flush to the database; reset with reset_window().
    TrafficCounters window_sent{}, window_received{};

    // Addresses this device has used, with when each was last seen.
    std::unordered_map<Ipv4Address, timeval, Ipv4Address::Hash> ipv4{};
    std::unordered_map<Ipv6Address, timeval, Ipv6Address::Hash> ipv6{};

    void reset_window()
    {
        window_sent = {};
        window_received = {};
    }
};

#endif
