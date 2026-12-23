#ifndef PARSERS_HPP
#define PARSERS_HPP

#include <PacketTypes.hpp>
#include <pcap/pcap.h>

/*
    function to parse the ethernet header of the packet.

    Note that the structure is 14 bytes:
    - 0-5 dst
    - 6-11 src
    - 12-13 EtherType

    If the ethertype shows ethertype 2 (0x8100 or VLAN),
    we have to read in some more info:
    - 2 bytes of tci
    - 2 bytes of the true ethertype

    So it can be 18 bytes instead of 14
    
    The preamble, sfd are NOT in the pcap's buffer.
*/
std::optional<size_t> parse_ethernet(
    const uint8_t* data, size_t len, ParsedPacket& out);

/*
    function to parse the ipv4 header of the packet.

    structure:
        - 0 version (high 4 bits) and ihl (low 4 bits)
        - 1 DSCP or ECN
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
std::optional<size_t> parse_ipv4(
    const uint8_t* data, size_t len, ParsedPacket& out);

// ARP over Ethernet/IPv4 (28 bytes)
//  0-1 hardware type (1 = Ethernet)   2-3 protocol type (0x0800)
//  4 hw addr len (6)   5 proto addr len (4)   6-7 opcode
//  8-13 sender MAC   14-17 sender IP   18-23 target MAC   24-27 target IP
std::optional<size_t> parse_arp(const uint8_t* data, size_t len, ParsedPacket& out);

// IPv6 (fixed 40 bytes)
//  0 version (high 4 bits) + start of traffic class; 1-3 rest of traffic class / flow label
//  4-5 payload length   6 next header   7 hop limit
//  8-23 source   24-39 destination
std::optional<size_t> parse_ipv6(const uint8_t* data, size_t len, ParsedPacket& out);

// TCP (20 bytes + options)
//  0-1 src port   2-3 dst port   4-7 sequence   8-11 acknowledgment
//  12 data offset (high 4 bits, in 4-byte words)
//  13 flags: FIN 0x01, SYN 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20
//  14-15 window   16-17 checksum   18-19 urgent pointer   20+ options
std::optional<size_t> parse_tcp(const uint8_t* data, size_t len, ParsedPacket& out);

// UDP (always 8 bytes)
//  0-1 src port   2-3 dst port   4-5 length (header + data)   6-7 checksum
std::optional<size_t> parse_udp(const uint8_t* data, size_t len, ParsedPacket& out);

// ICMP (8 bytes minimum)
//  0 type   1 code   2-3 checksum   4-7 depends on the type (echo id/seq, etc.)
std::optional<size_t> parse_icmp(const uint8_t* data, size_t len, ParsedPacket& out);

// Runs the whole chain: Ethernet -> ARP / IPv4 / IPv6 -> TCP / UDP / ICMP.
// Returns nullopt only if even the Ethernet header is unusable.
std::optional<ParsedPacket> parse_packet(const pcap_pkthdr& header, const uint8_t* packet);

#endif