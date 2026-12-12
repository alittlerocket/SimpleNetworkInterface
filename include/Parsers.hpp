#include <PacketTypes.hpp>

/*
    function to parse the ethernet header of the packet.

    Note that the structure is 14 bytes:
    - 6 dst
    - 6 src
    - 2 EtherType

    If the ethertype shows ethertype 2 (0x8100 or VLAN),
    we have to read in some more info:
    - 2 bytes of tci
    - 2 bytes of the true ethertype

    So it can be 18 bytes instead of 14
    
    The preamble, sfd are NOT in the pcap's buffer.
*/
std::optional<size_t> parse_ethernet(
    const uint8_t* data, size_t len, ParsedPacket& out);