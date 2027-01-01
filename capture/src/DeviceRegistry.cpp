#include "Address.hpp"
#include <DeviceRegistry.hpp>
#include <Constants.hpp>


// simple utilities that I use for checking what kind of packet it is.
namespace
{
    // Only LAN addresses are attributed to a device.
    bool is_local(const Ipv4Address& ip)
    {
        return ip[0] == IPV4_PRIVATE_A_FIRST ||
               (ip[0] == IPV4_PRIVATE_B_FIRST && (ip[1] & IPV4_PRIVATE_B_MASK) == IPV4_PRIVATE_B_PREFIX) ||
               (ip[0] == IPV4_PRIVATE_C_FIRST && ip[1] == IPV4_PRIVATE_C_SECOND) ||
               (ip[0] == IPV4_LINK_LOCAL_FIRST && ip[1] == IPV4_LINK_LOCAL_SECOND);
    }

    // Link-local (fe80::/10) and unique-local (fc00::/7) only.
    bool is_local(const Ipv6Address& ip)
    {
        return (ip[0] == IPV6_LINK_LOCAL_FIRST &&
                (ip[1] & IPV6_LINK_LOCAL_SECOND_MASK) == IPV6_LINK_LOCAL_SECOND_PREFIX) ||
               (ip[0] & IPV6_UNIQUE_LOCAL_FIRST_MASK) == IPV6_UNIQUE_LOCAL_FIRST_PREFIX;
    }
}

Device& DeviceRegistry::get_or_add(const MacAddress& mac, const timeval& now)
{
    auto [it, inserted] = _devices.try_emplace(mac);
    if (inserted) {
        it->second.mac = mac;
        it->second.first_seen = now;
        it->second.last_seen  = now;
    }
    return it->second;
}

void DeviceRegistry::observe(const ParsedPacket& pkt)
{
    // Capture time from pcap, not the time this function happens to run.
    const timeval& now = pkt.timestamp;

    const MacAddress& src = pkt.ethernet.src;
    const MacAddress& dst = pkt.ethernet.dst;
    const Delivery src_delivery = src.delivery();
    const Delivery dst_delivery = dst.delivery();
    const TransportProtocol protocol = pkt.transport_protocol();

    // A group bit in the source MAC means a malformed frame; skip it.
    if (src_delivery == Delivery::Unicast)
    {
        Device& dev = get_or_add(src, now);
        dev.last_seen = now;
        dev.sent.add(dst_delivery, pkt.wire_length);
        dev.bucket_sent.add(dst_delivery, pkt.wire_length);
        dev.protocol_sent.add(protocol, pkt.wire_length);
        dev.bucket_protocol_sent.add(protocol, pkt.wire_length);

        switch (pkt.network_protocol())
        {
            case NetworkProtocol::Arp:
                dev.ipv4[pkt.arp->sender_ip] = now;
                break;
            case NetworkProtocol::Ipv4:
                if (is_local(pkt.ipv4->src)) dev.ipv4[pkt.ipv4->src] = now;
                break;
            case NetworkProtocol::Ipv6:
                if (is_local(pkt.ipv6->src)) dev.ipv6[pkt.ipv6->src] = now;
                break;
            case NetworkProtocol::None:
                break;
        }
    }

    if (dst_delivery == Delivery::Unicast)
    {
        Device& dev = get_or_add(dst, now);
        dev.last_seen = now;
        dev.received.add(pkt.wire_length);
        dev.bucket_received.add(pkt.wire_length);
        dev.protocol_received.add(protocol, pkt.wire_length);
        dev.bucket_protocol_received.add(protocol, pkt.wire_length);
    }
}

void DeviceRegistry::reset_buckets()
{
    for (auto& [mac, dev] : _devices) dev.reset_bucket();
}


const DeviceRegistry::DeviceMap& DeviceRegistry::get_devices() const
{
    return _devices;
}