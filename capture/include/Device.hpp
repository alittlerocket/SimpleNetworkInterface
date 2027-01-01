#ifndef DEVICE_HPP
#define DEVICE_HPP

#include "Address.hpp"
#include <array>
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

// Traffic split by how it was delivered (unicast / multicast / broadcast).
struct DeliveryCounters
{
    std::array<TrafficCounters, static_cast<size_t>(Delivery::Count)> by_delivery{};

    void add(Delivery d, uint32_t wire_length)
    {
        by_delivery[static_cast<size_t>(d)].add(wire_length);
    }

    const TrafficCounters& operator[](Delivery d) const
    {
        return by_delivery[static_cast<size_t>(d)];
    }

    // All delivery types together.
    TrafficCounters total() const
    {
        TrafficCounters t;
        for (const auto& c : by_delivery)
        {
            t.packets += c.packets;
            t.bytes   += c.bytes;
        }
        return t;
    }
};

// Only what the capture observes
struct Device
{
    MacAddress mac{};

    // capture timestamps (sec + microsec) of when 
    // it was first seen or last seen
    timeval first_seen{}, last_seen{};

    // Lifetime totals

    // "sent" is counted by source MAC and split by delivery type (from the destination MAC).
    DeliveryCounters sent{};

    // "received" is counted by destination MAC, so it is always unicast.
    TrafficCounters  received{};

    // Totals for the current time bucket (one row in the usage table); cleared by reset_bucket().
    DeliveryCounters bucket_sent{};
    TrafficCounters  bucket_received{};

    // Addresses this device has used, with when each was last seen.
    std::unordered_map<Ipv4Address, timeval, Ipv4Address::Hash> ipv4{};
    std::unordered_map<Ipv6Address, timeval, Ipv6Address::Hash> ipv6{};

    void reset_bucket()
    {
        bucket_sent = {};
        bucket_received = {};
    }
};

#endif
