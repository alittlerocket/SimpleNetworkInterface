#include <PacketTypes.hpp>
#include <Parsers.hpp>
#include <Address.hpp>
#include <Constants.hpp>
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
    size_t offset = ETHERNET_HEADER_SIZE;

    // copy over dst and src
    std::memcpy(out.ethernet.dst.data(), data + off::eth::DST, MAC_SIZE);
    std::memcpy(out.ethernet.src.data(), data + off::eth::SRC, MAC_SIZE);

    // ethertype can be different if vlan
    uint16_t ethertype = read_u16(data + off::eth::ETHERTYPE);
    if (ethertype == ETHERTYPE_VLAN)
    {
        uint16_t tci = read_u16(data + off::eth::VLAN_TCI);
        out.vlan_id = tci & VLAN_ID_MASK;
        ethertype = read_u16(data + off::eth::VLAN_ETHERTYPE);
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

    ip.version = data[off::ipv4::VERSION_IHL] >> VERSION_SHIFT;
    ip.ihl = data[off::ipv4::VERSION_IHL] & LOW_NIBBLE_MASK;
    if (ip.version != IPV4_VERSION || ip.ihl < IPV4_MIN_IHL) return std::nullopt;

    const size_t header_length = static_cast<size_t>(ip.ihl) * WORD_SIZE;
    if (len < header_length) return std::nullopt;

    // DSCP (high 6 bits) and ECN (low 2 bits).
    ip.dscp = data[off::ipv4::DSCP_ECN] >> DSCP_SHIFT;
    ip.ecn = data[off::ipv4::DSCP_ECN] & ECN_MASK;

    ip.total_length   = read_u16(data + off::ipv4::TOTAL_LEN);
    ip.identification = read_u16(data + off::ipv4::ID);

    // These bytes pack 3 flag bits and a 13-bit fragment offset.
    const uint16_t flags_and_offset = read_u16(data + off::ipv4::FLAGS_FRAG);
    ip.flags = static_cast<uint8_t>(flags_and_offset >> IPV4_FLAGS_SHIFT);
    ip.fragment_offset = flags_and_offset & IPV4_FRAG_OFFSET_MASK;

    ip.ttl = data[off::ipv4::TTL];
    ip.protocol = data[off::ipv4::PROTOCOL];
    ip.checksum = read_u16(data + off::ipv4::CHECKSUM);

    std::memcpy(ip.src.data(), data + off::ipv4::SRC, IPV4_ADDR_SIZE);
    std::memcpy(ip.dst.data(), data + off::ipv4::DST, IPV4_ADDR_SIZE);

    out.ipv4 = ip;
    return header_length;   // the next parser starts after any options
}


std::optional<size_t> parse_arp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < ARP_IPV4_SIZE) return std::nullopt;

    // We only handle ARP for IPv4 over Ethernet.
    if (read_u16(data + off::arp::HW_TYPE) != ARP_HW_ETHERNET ||
        read_u16(data + off::arp::PROTO_TYPE) != ETHERTYPE_IPV4 ||
        data[off::arp::HW_LEN] != MAC_SIZE ||
        data[off::arp::PROTO_LEN] != IPV4_ADDR_SIZE)
    {
        return std::nullopt;
    }

    ArpPacket arp;
    arp.opcode = read_u16(data + off::arp::OPCODE);
    std::memcpy(arp.sender_mac.data(), data + off::arp::SENDER_MAC, MAC_SIZE);
    std::memcpy(arp.sender_ip.data(),  data + off::arp::SENDER_IP,  IPV4_ADDR_SIZE);
    std::memcpy(arp.target_mac.data(), data + off::arp::TARGET_MAC, MAC_SIZE);
    std::memcpy(arp.target_ip.data(),  data + off::arp::TARGET_IP,  IPV4_ADDR_SIZE);

    out.arp = arp;
    return ARP_IPV4_SIZE;
}


std::optional<size_t> parse_ipv6(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < IPV6_HEADER_SIZE) return std::nullopt;
    if ((data[off::ipv6::VERSION] >> VERSION_SHIFT) != IPV6_VERSION) return std::nullopt;

    Ipv6Header ip;
    ip.payload_length = read_u16(data + off::ipv6::PAYLOAD_LENGTH);
    ip.next_header    = data[off::ipv6::NEXT_HEADER];
    ip.hop_limit      = data[off::ipv6::HOP_LIMIT];
    std::memcpy(ip.src.data(), data + off::ipv6::SRC, IPV6_ADDR_SIZE);
    std::memcpy(ip.dst.data(), data + off::ipv6::DST, IPV6_ADDR_SIZE);

    out.ipv6 = ip;
    return IPV6_HEADER_SIZE;
}


std::optional<size_t> parse_tcp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < TCP_MIN_HEADER_SIZE) return std::nullopt;

    const uint8_t data_offset = data[off::tcp::DATA_OFFSET] >> VERSION_SHIFT;
    if (data_offset < TCP_MIN_DATA_OFFSET) return std::nullopt;

    const size_t header_length = static_cast<size_t>(data_offset) * WORD_SIZE;
    if (len < header_length) return std::nullopt;

    TcpHeader tcp;
    tcp.src_port      = read_u16(data + off::tcp::SRC_PORT);
    tcp.dst_port      = read_u16(data + off::tcp::DST_PORT);
    tcp.seq           = read_u32(data + off::tcp::SEQ);
    tcp.ack           = read_u32(data + off::tcp::ACK);
    tcp.header_length = static_cast<uint8_t>(header_length);

    const uint8_t f = data[off::tcp::FLAGS];
    tcp.flags.fin = (f & TCP_FLAG_FIN) != 0;
    tcp.flags.syn = (f & TCP_FLAG_SYN) != 0;
    tcp.flags.rst = (f & TCP_FLAG_RST) != 0;
    tcp.flags.psh = (f & TCP_FLAG_PSH) != 0;
    tcp.flags.ack = (f & TCP_FLAG_ACK) != 0;
    tcp.flags.urg = (f & TCP_FLAG_URG) != 0;

    out.tcp = tcp;
    return header_length;
}


std::optional<size_t> parse_udp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < UDP_HEADER_SIZE) return std::nullopt;

    UdpHeader udp;
    udp.src_port = read_u16(data + off::udp::SRC_PORT);
    udp.dst_port = read_u16(data + off::udp::DST_PORT);
    udp.length   = read_u16(data + off::udp::LENGTH);

    out.udp = udp;
    return UDP_HEADER_SIZE;
}


std::optional<size_t> parse_icmp(const uint8_t* data, size_t len, ParsedPacket& out)
{
    if (len < ICMP_MIN_HEADER_SIZE) return std::nullopt;

    IcmpHeader icmp;
    icmp.type = data[off::icmp::TYPE];
    icmp.code = data[off::icmp::CODE];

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
            break; 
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