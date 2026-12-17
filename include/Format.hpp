#include "PacketTypes.hpp"
#include <string>

std::string mac_to_string(const MacAddress& mac);      // "aa:bb:cc:00:11:22"
std::string ipv4_to_string(const Ipv4Address& ip);     // "192.168.1.5"
std::string ipv6_to_string(const Ipv6Address& ip);     // "fe80:0:0:0:..." (not compressed)

// "aa:..:01 -> ff:..:ff | ARP who-has 192.168.1.1 tell 192.168.1.20 | 42 B"
// "aa:..:01 -> bb:..:02 | IPv4 192.168.1.20:51234 -> 203.0.113.7:443 TCP [SYN] | 66 B"
std::string summarize_packet(const ParsedPacket& pkt);