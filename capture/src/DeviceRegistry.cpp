#include <DeviceRegistry.hpp>

namespace
{
    // Group (multicast/broadcast) addresses have the low bit of the first byte set.
    bool is_unicast(const MacAddress& mac) { return !(mac[0] & 0x01); }

    // Only LAN addresses are attributed to a device. Packets from the router carry
    // internet source IPs, which must not be credited to the router's MAC.
    bool is_local(const Ipv4Address& ip)
    {
        return ip[0] == 10 ||
               (ip[0] == 172 && (ip[1] & 0xF0) == 16) ||
               (ip[0] == 192 && ip[1] == 168) ||
               (ip[0] == 169 && ip[1] == 254);
    }

    // Link-local (fe80::/10) and unique-local (fc00::/7) only.
    bool is_local(const Ipv6Address& ip)
    {
        return (ip[0] == 0xFE && (ip[1] & 0xC0) == 0x80) || (ip[0] & 0xFE) == 0xFC;
    }
}

Device& DeviceRegistry::get_or_add(const MacAddress& mac, const timeval& now)
{
    return _devices.try_emplace(mac, Device{
        .mac        = mac,
        .first_seen = now,
        .last_seen  = now,
    }).first->second;
}

void DeviceRegistry::observe(const ParsedPacket& pkt)
{
    // Capture time from pcap, not the time this function happens to run.
    const timeval& now = pkt.timestamp;

    const MacAddress& src = pkt.ethernet.src;
    if (is_unicast(src))
    {
        Device& dev = get_or_add(src, now);
        dev.last_seen = now;
        dev.sent.add(pkt.wire_length);
        dev.window_sent.add(pkt.wire_length);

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

    // On a mirror port, downloads arrive addressed to the device, so count those too.
    const MacAddress& dst = pkt.ethernet.dst;
    if (is_unicast(dst))
    {
        Device& dev = get_or_add(dst, now);
        dev.last_seen = now;
        dev.received.add(pkt.wire_length);
        dev.window_received.add(pkt.wire_length);
    }
}

void DeviceRegistry::reset_windows()
{
    for (auto& [mac, dev] : _devices) dev.reset_window();
}
