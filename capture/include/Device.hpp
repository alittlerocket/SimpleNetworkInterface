#ifndef DEVICE_HPP
#define DEVICE_HPP

#include "Address.hpp"
#include "PacketTypes.hpp"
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

// Traffic split by the values of an enum that ends in Count (Delivery, TransportProtocol).
template <typename Enum>
struct CountersBy
{
    std::array<TrafficCounters, static_cast<size_t>(Enum::Count)> counts{};

    void add(Enum e, uint32_t wire_length)
    {
        counts[static_cast<size_t>(e)].add(wire_length);
    }

    const TrafficCounters& operator[](Enum e) const
    {
        return counts[static_cast<size_t>(e)];
    }

    // All values together.
    TrafficCounters total() const
    {
        TrafficCounters t;
        for (const auto& c : counts)
        {
            t.packets += c.packets;
            t.bytes   += c.bytes;
        }
        return t;
    }
};

// unicast / multicast / broadcast
using DeliveryCounters = CountersBy<Delivery>;

// tcp / udp / icmp / other (TransportProtocol::None: ARP, unknown, later IP fragments)
using ProtocolCounters = CountersBy<TransportProtocol>;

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

    // The same traffic split by transport protocol.
    ProtocolCounters protocol_sent{}, protocol_received{};

    // Totals for the current time bucket (one row in usage, and one per protocol in
    // usage_by_protocol); cleared by reset_bucket().
    DeliveryCounters bucket_sent{};
    TrafficCounters  bucket_received{};
    ProtocolCounters bucket_protocol_sent{}, bucket_protocol_received{};

    // Addresses this device has used, with when each was last seen.
    std::unordered_map<Ipv4Address, timeval, Ipv4Address::Hash> ipv4{};
    std::unordered_map<Ipv6Address, timeval, Ipv6Address::Hash> ipv6{};

    void reset_bucket()
    {
        bucket_sent = {};
        bucket_received = {};
        bucket_protocol_sent = {};
        bucket_protocol_received = {};
    }
};

#endif
