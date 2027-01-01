#include <Format.hpp>

#include <cstdio>
#include <sstream>

namespace
{
    // "ip" or "ip:port"; IPv6 addresses get brackets when a port is attached.
    std::string endpoint(const std::string& ip, bool is_v6, std::optional<uint16_t> port)
    {
        if (!port) return ip;
        return is_v6 ? "[" + ip + "]:" + std::to_string(*port)
                     : ip + ":" + std::to_string(*port);
    }
}

// Layer 2

std::string EthernetHeader::to_string() const
{
    char type[7];   // "0x" + 4 hex digits + terminating null
    std::snprintf(type, sizeof(type), "0x%04x", ethertype);
    return src.to_string() + " -> " + dst.to_string() + " ethertype " + type;
}

// Layer 3

std::string ArpPacket::to_string() const
{
    if (opcode == ARP_OP_REQUEST)
        return "ARP who-has " + target_ip.to_string() + " tell " + sender_ip.to_string();
    if (opcode == ARP_OP_REPLY)
        return "ARP " + sender_ip.to_string() + " is-at " + sender_mac.to_string();
    return "ARP opcode " + std::to_string(opcode);
}

std::string Ipv4Header::to_string() const
{
    std::string s = "IPv4 " + src.to_string() + " -> " + dst.to_string() +
                    " proto " + std::to_string(protocol) +
                    " ttl " + std::to_string(ttl) +
                    " len " + std::to_string(total_length);
    if (dont_fragment())  s += " [DF]";
    if (more_fragments()) s += " [MF]";
    if (fragment_offset)  s += " frag " + std::to_string(fragment_offset);
    return s;
}

std::string Ipv6Header::to_string() const
{
    return "IPv6 " + src.to_string() + " -> " + dst.to_string() +
           " next " + std::to_string(next_header) +
           " hop " + std::to_string(hop_limit) +
           " len " + std::to_string(payload_length);
}

// Layer 4

std::string TcpFlags::to_string() const
{
    std::string s;
    auto add = [&s](bool on, const char* name)
    {
        if (!on) return;
        if (!s.empty()) s += ',';
        s += name;
    };
    add(syn, "SYN");
    add(ack, "ACK");
    add(fin, "FIN");
    add(rst, "RST");
    add(psh, "PSH");
    add(urg, "URG");
    return s;
}

std::string TcpHeader::to_string() const
{
    return "TCP " + std::to_string(src_port) + " -> " + std::to_string(dst_port) +
           " [" + flags.to_string() + "]" +
           " seq " + std::to_string(seq) +
           " ack " + std::to_string(ack);
}

std::string UdpHeader::to_string() const
{
    return "UDP " + std::to_string(src_port) + " -> " + std::to_string(dst_port) +
           " len " + std::to_string(length);
}

std::string IcmpHeader::to_string() const
{
    return "ICMP type " + std::to_string(type) + " code " + std::to_string(code);
}

// Whole packet

std::string ParsedPacket::to_string() const
{
    std::ostringstream os;
    os << ethernet.src.to_string() << " -> " << ethernet.dst.to_string();

    if (vlan_id) os << " vlan " << *vlan_id;

    const NetworkProtocol l3 = network_protocol();
    switch (l3)
    {
        case NetworkProtocol::Arp:
            os << " | " << arp->to_string();
            break;

        case NetworkProtocol::Ipv4:
        case NetworkProtocol::Ipv6:
        {
            const bool is_v6 = (l3 == NetworkProtocol::Ipv6);

            std::optional<uint16_t> src_port, dst_port;
            std::string proto;

            switch (transport_protocol())
            {
                case TransportProtocol::Tcp:
                    src_port = tcp->src_port;
                    dst_port = tcp->dst_port;
                    proto = "TCP [" + tcp->flags.to_string() + "]";
                    break;
                case TransportProtocol::Udp:
                    src_port = udp->src_port;
                    dst_port = udp->dst_port;
                    proto = "UDP";
                    break;
                case TransportProtocol::Icmp:
                    proto = icmp->to_string();
                    break;
                case TransportProtocol::None:
                    proto = "proto " + std::to_string(is_v6 ? ipv6->next_header
                                                            : ipv4->protocol);
                    break;
                case TransportProtocol::Count:
                    break;  // not a real protocol
            }

            const std::string src = is_v6 ? ipv6->src.to_string() : ipv4->src.to_string();
            const std::string dst = is_v6 ? ipv6->dst.to_string() : ipv4->dst.to_string();

            os << " | " << (is_v6 ? "IPv6 " : "IPv4 ")
               << endpoint(src, is_v6, src_port) << " -> "
               << endpoint(dst, is_v6, dst_port) << ' ' << proto;
            break;
        }

        case NetworkProtocol::None:
            os << " | ethertype 0x" << std::hex << ethernet.ethertype << std::dec;
            break;
    }

    os << " | " << wire_length << " B";
    return os.str();
}

std::string summarize_packet(const ParsedPacket& pkt)
{
    return pkt.to_string();
}
