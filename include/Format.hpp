#ifndef FORMAT_HPP
#define FORMAT_HPP

#include "PacketTypes.hpp"
#include <string>

// "aa:..:01 -> ff:..:ff | ARP who-has 192.168.1.1 tell 192.168.1.20 | 42 B"
// "aa:..:01 -> bb:..:02 | IPv4 192.168.1.20:51234 -> 203.0.113.7:443 TCP [SYN] | 66 B"
std::string summarize_packet(const ParsedPacket& pkt);

#endif