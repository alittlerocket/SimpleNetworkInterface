#include <PacketTypes.hpp>
#include <Parsers.hpp>
#include <Address.hpp>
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


    // 32-bit big-endian value (same idea as read_u16).
    uint32_t read_u32(const uint8_t* p)
    {
        return (static_cast<uint32_t>(p[0]) << 24) |
            (static_cast<uint32_t>(p[1]) << 16) |
            (static_cast<uint32_t>(p[2]) << 8)  |
                static_cast<uint32_t>(p[3]);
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


std::optional<size_t> parse_ipv4(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < IPV4_MIN_HEADER_SIZE) return std::nullopt;

    Ipv4Header ip;

    //byte 0
    ip.version = data[0] >> 4;
    ip.ihl = data[0] & 0x0F;
    if (ip.version != 4 || ip.ihl < 5) return std::nullopt;

    const size_t header_length = static_cast<size_t>(ip.ihl) * 4;
    if (len < header_length) return std::nullopt;

    // byte 1: DSCP (high 6 bits) and ECN (low 2 bits).
    ip.dscp = data[1] >> 2;
    ip.ecn = data[1] & 0x03;

    //byte 2-3: total len
    ip.total_length   = read_u16(data + 2);

    // byte 4-5: id
    ip.identification = read_u16(data + 4);

    // Bytes 6-7 pack 3 flag bits and a 13-bit fragment offset.
    const uint16_t flags_and_offset = read_u16(data + 6);
    ip.flags = static_cast<uint8_t>(flags_and_offset >> 13);
    ip.fragment_offset = flags_and_offset & 0x1FFF;

    ip.ttl = data[8];
    ip.protocol = data[9];
    ip.checksum = read_u16(data + 10);

    std::memcpy(ip.src.data(), data + 12, 4);
    std::memcpy(ip.dst.data(), data + 16, 4);

    out.ipv4 = ip;
    return header_length;   // the next parser starts after any options
}


std::optional<size_t> parse_arp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < ARP_IPV4_SIZE) return std::nullopt;

    // We only handle ARP for IPv4 over Ethernet.
    if (read_u16(data) != 1 || read_u16(data + 2) != ETHERTYPE_IPV4 ||
        data[4] != 6 || data[5] != 4)
    {
        return std::nullopt;
    }

    ArpPacket arp;
    arp.opcode = read_u16(data + 6);
    std::memcpy(arp.sender_mac.data(), data + 8,  6);
    std::memcpy(arp.sender_ip.data(),  data + 14, 4);
    std::memcpy(arp.target_mac.data(), data + 18, 6);
    std::memcpy(arp.target_ip.data(),  data + 24, 4);

    out.arp = arp;
    return ARP_IPV4_SIZE;
}


std::optional<size_t> parse_ipv6(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < IPV6_HEADER_SIZE) return std::nullopt;
    if ((data[0] >> 4) != 6) return std::nullopt;

    Ipv6Header ip;
    ip.payload_length = read_u16(data + 4);
    ip.next_header    = data[6];
    ip.hop_limit      = data[7];
    std::memcpy(ip.src.data(), data + 8,  16);
    std::memcpy(ip.dst.data(), data + 24, 16);

    out.ipv6 = ip;
    return IPV6_HEADER_SIZE;
}


std::optional<size_t> parse_tcp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < TCP_MIN_HEADER_SIZE) return std::nullopt;

    const uint8_t data_offset = data[12] >> 4;
    if (data_offset < 5) return std::nullopt;

    const size_t header_length = static_cast<size_t>(data_offset) * 4;
    if (len < header_length) return std::nullopt;

    TcpHeader tcp;
    tcp.src_port      = read_u16(data);
    tcp.dst_port      = read_u16(data + 2);
    tcp.seq           = read_u32(data + 4);
    tcp.ack           = read_u32(data + 8);
    tcp.header_length = static_cast<uint8_t>(header_length);

    const uint8_t f = data[13];
    tcp.flags.fin = (f & 0x01) != 0;
    tcp.flags.syn = (f & 0x02) != 0;
    tcp.flags.rst = (f & 0x04) != 0;
    tcp.flags.psh = (f & 0x08) != 0;
    tcp.flags.ack = (f & 0x10) != 0;
    tcp.flags.urg = (f & 0x20) != 0;

    out.tcp = tcp;
    return header_length;
}


std::optional<size_t> parse_udp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < UDP_HEADER_SIZE) return std::nullopt;

    UdpHeader udp;
    udp.src_port = read_u16(data);
    udp.dst_port = read_u16(data + 2);
    udp.length   = read_u16(data + 4);

    out.udp = udp;
    return UDP_HEADER_SIZE;
}


std::optional<size_t> parse_icmp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < ICMP_MIN_HEADER_SIZE) return std::nullopt;

    IcmpHeader icmp;
    icmp.type = data[0];
    icmp.code = data[1];

    out.icmp = icmp;
    return ICMP_MIN_HEADER_SIZE;
}


std::optional<ParsedPacket> parse_packet(const pcap_pkthdr& header, const uint8_t* packet)
{
    ParsedPacket pkt;
    pkt.timestamp       = header.ts;
    pkt.wire_length     = header.len;
    pkt.captured_length = header.caplen;

    const size_t len = header.caplen;
    size_t offset = 0;

    const auto eth = parse_ethernet(packet, len, pkt);
    if (!eth) return std::nullopt;
    offset += *eth;

    // Layer 3. For IP, remember which transport protocol comes next.
    uint8_t transport = 0;
    switch (pkt.ethernet.ethertype)
    {
        case ETHERTYPE_IPV4:
            if (const auto ip = parse_ipv4(packet + offset, len - offset, pkt))
            {
                offset += *ip;
                // Only the first fragment carries a transport header.
                if (pkt.ipv4->fragment_offset == 0) transport = pkt.ipv4->protocol;
            }
            break;

        case ETHERTYPE_IPV6:
            if (const auto ip = parse_ipv6(packet + offset, len - offset, pkt))
            {
                offset += *ip;
                // If next_header is an extension header, this stays unrecognized for now.
                transport = pkt.ipv6->next_header;
            }
            break;

        case ETHERTYPE_ARP:
            if (const auto arp = parse_arp(packet + offset, len - offset, pkt))
            {
                offset += *arp;
            }
            break;

        default:
            break;  // unknown EtherType: keep what we have
    }

    // Layer 4
    switch (transport)
    {
        case IP_PROTO_TCP:
            if (const auto n = parse_tcp(packet + offset, len - offset, pkt)) offset += *n;
            break;
        case IP_PROTO_UDP:
            if (const auto n = parse_udp(packet + offset, len - offset, pkt)) offset += *n;
            break;
        case IP_PROTO_ICMP:
            if (const auto n = parse_icmp(packet + offset, len - offset, pkt)) offset += *n;
            break;
        default:
            break;
    }

    pkt.payload_offset = offset;
    pkt.payload_length = len - offset;   // may include Ethernet padding on small packets
    return pkt;
}