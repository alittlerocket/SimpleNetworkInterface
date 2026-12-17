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

    // "SYN,ACK" etc.
    std::string tcp_flags_to_string(const TcpFlags& f)
    {
        std::string s;
        auto add = [&s](bool on, const char* name)
        {
            if (!on) return;
            if (!s.empty()) s += ',';
            s += name;
        };
        add(f.syn, "SYN");
        add(f.ack, "ACK");
        add(f.fin, "FIN");
        add(f.rst, "RST");
        add(f.psh, "PSH");
        add(f.urg, "URG");
        return s;
    }
}

std::string mac_to_string(const MacAddress& mac)
{
    char buf[18];   // 17 characters + terminating null
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

std::string ipv4_to_string(const Ipv4Address& ip)
{
    char buf[16];   // "255.255.255.255" + terminating null
    std::snprintf(buf, sizeof(buf), "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

std::string ipv6_to_string(const Ipv6Address& ip)
{
    // Eight 16-bit groups in hex. The "::" shorthand is skipped for simplicity.
    std::ostringstream os;
    os << std::hex;
    for (size_t i = 0; i < 8; ++i)
    {
        if (i != 0) os << ':';
        os << ((ip[2 * i] << 8) | ip[2 * i + 1]);
    }
    return os.str();
}

std::string summarize_packet(const ParsedPacket& pkt)
{
    std::ostringstream os;
    os << mac_to_string(pkt.ethernet.src) << " -> " << mac_to_string(pkt.ethernet.dst);

    if (pkt.vlan_id) os << " vlan " << *pkt.vlan_id;

    if (pkt.arp)
    {
        const ArpPacket& a = *pkt.arp;
        if (a.opcode == 1)
            os << " | ARP who-has " << ipv4_to_string(a.target_ip)
               << " tell " << ipv4_to_string(a.sender_ip);
        else if (a.opcode == 2)
            os << " | ARP " << ipv4_to_string(a.sender_ip)
               << " is-at " << mac_to_string(a.sender_mac);
        else
            os << " | ARP opcode " << a.opcode;
    }
    else if (pkt.ipv4 || pkt.ipv6)
    {
        const bool is_v6 = pkt.ipv6.has_value();

        std::optional<uint16_t> src_port, dst_port;
        std::string proto;

        if (pkt.tcp)
        {
            src_port = pkt.tcp->src_port;
            dst_port = pkt.tcp->dst_port;
            proto = "TCP [" + tcp_flags_to_string(pkt.tcp->flags) + "]";
        }
        else if (pkt.udp)
        {
            src_port = pkt.udp->src_port;
            dst_port = pkt.udp->dst_port;
            proto = "UDP";
        }
        else if (pkt.icmp)
        {
            proto = "ICMP type " + std::to_string(pkt.icmp->type) +
                    " code " + std::to_string(pkt.icmp->code);
        }
        else
        {
            proto = "proto " + std::to_string(is_v6 ? pkt.ipv6->next_header
                                                    : pkt.ipv4->protocol);
        }

        const std::string src = is_v6 ? ipv6_to_string(pkt.ipv6->src)
                                      : ipv4_to_string(pkt.ipv4->src);
        const std::string dst = is_v6 ? ipv6_to_string(pkt.ipv6->dst)
                                      : ipv4_to_string(pkt.ipv4->dst);

        os << " | " << (is_v6 ? "IPv6 " : "IPv4 ")
           << endpoint(src, is_v6, src_port) << " -> "
           << endpoint(dst, is_v6, dst_port) << ' ' << proto;
    }
    else
    {
        os << " | ethertype 0x" << std::hex << pkt.ethernet.ethertype << std::dec;
    }

    os << " | " << pkt.wire_length << " B";
    return os.str();
}