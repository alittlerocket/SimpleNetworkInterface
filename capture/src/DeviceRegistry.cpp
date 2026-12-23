#include <DeviceRegistry.hpp>

void DeviceRegistry::observe(const ParsedPacket& pkt)
{
    const MacAddress& mac = pkt.ethernet.src;

    // group addr (multicast/broadcast) is invalid.
    if (mac[0] & 0x01) return;

    // Capture time from pcap, not the time this function happens to run.
    const timeval& now = pkt.timestamp;
    
    Device& dev = _devices.try_emplace(mac, Device{
        .mac          = mac,
        .label        = "",
        .first_seen   = now,
        .last_seen    = now,
        .packet_count = 0,
        .byte_count   = 0,
    }).first->second;
    
    dev.last_seen = now;
    dev.packet_count++;
    dev.byte_count += pkt.wire_length;
}
