#ifndef PACKET_TYPES_HPP
#define PACKET_TYPES_HPP

#include <optional>
#include <string>
#include <sys/time.h>

#include <Address.hpp>

// Layer 2
struct EthernetHeader
{
    MacAddress dst{};
    MacAddress src{};
    uint16_t   ethertype = 0;

    // "aa:bb:cc:00:11:22 -> ff:ff:ff:ff:ff:ff ethertype 0x0806"
    std::string to_string() const;
};

// Layer 3

// remember that ARP typically works with iPv4
struct ArpPacket
{
    // 1 = request (who-has), 2 = reply (is-at)
    uint16_t    opcode = 0;     
    MacAddress  sender_mac{};
    Ipv4Address sender_ip{};
    MacAddress  target_mac{};
    Ipv4Address target_ip{};

    // "ARP who-has 192.168.1.1 tell 192.168.1.20" / "ARP 192.168.1.1 is-at aa:..:01"
    std::string to_string() const;
};


/*
structure:
    - 0 version (high 4 bits) and ihl (low 4 bits)
    - 1 DSCP and ECN
    - 2-3 total length (header + payload)
    - 4-5 identification
    - 6-7 flags (top 3 bits) and fragment offset (low 13)
    - 8 TTL
    - 9 protocol (6=tcp, 17=udp, 1=ICMP)
    - 10-11 (header checksum)
    - 12-15 source ip
    - 16-19 dest ip
    - 20 options if IHL>5
*/
struct Ipv4Header
{
    uint8_t     version = 0;          // byte 0, high 4 bits (always 4)
    uint8_t     ihl = 0;              // byte 0, low 4 bits (header length in 4-byte words)
    uint8_t     dscp = 0;             // byte 1, high 6 bits
    uint8_t     ecn = 0;              // byte 1, low 2 bits
    uint16_t    total_length = 0;     // bytes 2-3 (header + payload)
    uint16_t    identification = 0;   // bytes 4-5
    uint8_t     flags = 0;            // bytes 6-7, top 3 bits: 0b100 reserved, 0b010 DF, 0b001 MF
    uint16_t    fragment_offset = 0;  // bytes 6-7, low 13 bits (in 8-byte units)
    uint8_t     ttl = 0;              // byte 8
    uint8_t     protocol = 0;         // byte 9 (IP_PROTO_*)
    uint16_t    checksum = 0;         // bytes 10-11
    Ipv4Address src{};                // bytes 12-15
    Ipv4Address dst{};                // bytes 16-19

    // Header length in bytes, including options (IHL counts 4-byte words).
    size_t header_length() const { return static_cast<size_t>(ihl) * 4; }
    bool dont_fragment()  const { return flags & 0x2; }
    bool more_fragments() const { return flags & 0x1; }

    // "IPv4 192.168.1.20 -> 203.0.113.7 proto 6 ttl 64 len 60 [DF]"
    std::string to_string() const;
};

struct Ipv6Header
{
    Ipv6Address src{};
    Ipv6Address dst{};
    uint8_t     next_header = 0;
    uint8_t     hop_limit = 0;
    uint16_t    payload_length = 0;

    // "IPv6 fe80:0:0:0:... -> ff02:0:0:0:... next 17 hop 255 len 40"
    std::string to_string() const;
};

// Layer 4
struct TcpFlags
{
    bool fin = false;
    bool syn = false;
    bool rst = false;
    bool psh = false;
    bool ack = false;
    bool urg = false;

    // "SYN,ACK" (empty if no flags are set)
    std::string to_string() const;
};

struct TcpHeader
{
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint32_t seq = 0;
    uint32_t ack = 0;
    uint8_t  header_length = 0; 
    TcpFlags flags{};

    // "TCP 51234 -> 443 [SYN,ACK] seq 1000 ack 2000"
    std::string to_string() const;
};

struct UdpHeader
{
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    uint16_t length = 0;

    // "UDP 5353 -> 5353 len 40"
    std::string to_string() const;
};

struct IcmpHeader
{
    uint8_t type = 0;
    uint8_t code = 0;

    // "ICMP type 8 code 0"
    std::string to_string() const;
};

// Which layer 3 / layer 4 header was decoded. None means nothing was decoded
// at that layer (unknown EtherType or protocol, truncated packet, ARP has no L4, ...).
enum class NetworkProtocol : uint8_t
{
    None,
    Arp,
    Ipv4,
    Ipv6,
};

enum class TransportProtocol : uint8_t
{
    None,
    Tcp,
    Udp,
    Icmp,
    Count,  // number of values above, for sizing arrays
};

// The result of decoding one captured packet
struct ParsedPacket
{
    // Capture metadata (copied from pcap_pkthdr)
    timeval  timestamp{};
    uint32_t wire_length = 0;           // header.len: use this when counting bytes
    uint32_t captured_length = 0;       // header.caplen

    // Layer 2
    EthernetHeader          ethernet{};
    std::optional<uint16_t> vlan_id;

    // Layer 3 (at most one is set)
    std::optional<ArpPacket>  arp;
    std::optional<Ipv4Header> ipv4;
    std::optional<Ipv6Header> ipv6;

    // Layer 4 (at most one is set)
    std::optional<TcpHeader>  tcp;
    std::optional<UdpHeader>  udp;
    std::optional<IcmpHeader> icmp;

    // Where the application payload begins within the captured bytes,
    // and how many payload bytes were actually captured.
    size_t payload_offset = 0;
    size_t payload_length = 0;

    // Derived from the optionals above
    NetworkProtocol network_protocol() const
    {
        if (arp)  return NetworkProtocol::Arp;
        if (ipv4) return NetworkProtocol::Ipv4;
        if (ipv6) return NetworkProtocol::Ipv6;
        return NetworkProtocol::None;
    }

    TransportProtocol transport_protocol() const
    {
        if (tcp)  return TransportProtocol::Tcp;
        if (udp)  return TransportProtocol::Udp;
        if (icmp) return TransportProtocol::Icmp;
        return TransportProtocol::None;
    }

    // One-line summary:
    // "aa:..:01 -> ff:..:ff | ARP who-has 192.168.1.1 tell 192.168.1.20 | 42 B"
    // "aa:..:01 -> bb:..:02 | IPv4 192.168.1.20:51234 -> 203.0.113.7:443 TCP [SYN] | 66 B"
    std::string to_string() const;
};

#endif