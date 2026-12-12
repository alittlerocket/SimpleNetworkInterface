#include "PacketTypes.hpp"
#include <Parsers.hpp>
#include <cstdint>
#include <cstring>
#include <optional>

namespace
{
    // big endian
    uint16_t read_u16(const uint8_t* p)
    {
        return static_cast<uint16_t>((p[0] << 8) | p[1]);
    }
}

std::optional<size_t> parse_ethernet(
    const uint8_t* data, size_t len, ParsedPacket& out
)
{   
    // less than ethernet header size with vlan means it's not a ethernet header
    if (len < ETHERNET_HEADER_SIZE + VLAN_TAG_SIZE) return std::nullopt;

    // default ethernet header size
    size_t offset = 14;

    // copy over dst and src
    std::memcpy(out.ethernet.dst.data(), data, 6);
    std::memcpy(out.ethernet.src.data(), data + 6, 6);

    // ethertype can be different if vlan
    uint16_t ethertype = read_u16(data + 12);
    if (ethertype == ETHERTYPE_VLAN)
    {
        uint16_t tci = read_u16(data + 14);
        out.vlan_id = tci & 0x0FFF;
        ethertype = read_u16(data + 16);
        offset += VLAN_TAG_SIZE;
    }
    out.ethernet.ethertype = ethertype;

    // tell user what the offset is for the next layer.
    return offset;
}