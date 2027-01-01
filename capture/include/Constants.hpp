#ifndef CONSTANTS_HPP
#define CONSTANTS_HPP

#include <cstddef>
#include <cstdint>

// Address sizes in bytes
inline constexpr size_t MAC_SIZE       = 6;
inline constexpr size_t IPV4_ADDR_SIZE = 4;
inline constexpr size_t IPV6_ADDR_SIZE = 16;
inline constexpr size_t IPV6_GROUPS    = 8;   // 16-bit groups in the text form

// MAC address bits. Only the destination MAC uses these; a valid source is always unicast.
inline constexpr uint8_t MAC_GROUP_BIT       = 0x01;  // I/G bit of byte 0: set = multicast/broadcast
inline constexpr uint8_t MAC_BROADCAST_OCTET = 0xFF;  // ff:ff:ff:ff:ff:ff = broadcast

//the usual constant for mixing hashes together.
inline constexpr uint64_t GOLDEN_RATIO_64 = 0x9e3779b97f4a7c15ULL;

// Protocol constants
inline constexpr uint16_t ETHERTYPE_IPV4 = 0x0800;
inline constexpr uint16_t ETHERTYPE_ARP  = 0x0806;
inline constexpr uint16_t ETHERTYPE_VLAN = 0x8100;
inline constexpr uint16_t ETHERTYPE_IPV6 = 0x86DD;
inline constexpr uint8_t IP_PROTO_ICMP   = 1;
inline constexpr uint8_t IP_PROTO_TCP    = 6;
inline constexpr uint8_t IP_PROTO_UDP    = 17;
inline constexpr uint8_t IP_PROTO_ICMPV6 = 58;

// ARP
inline constexpr uint16_t ARP_HW_ETHERNET = 1;
inline constexpr uint16_t ARP_OP_REQUEST  = 1;   // who-has
inline constexpr uint16_t ARP_OP_REPLY    = 2;   // is-at

// Minimum header sizes in bytes (used for bounds checks while parsing)
inline constexpr size_t ETHERNET_HEADER_SIZE = 14;
inline constexpr size_t VLAN_TAG_SIZE        = 4;
inline constexpr size_t ARP_IPV4_SIZE        = 28;
inline constexpr size_t IPV4_MIN_HEADER_SIZE = 20;
inline constexpr size_t IPV6_HEADER_SIZE     = 40;
inline constexpr size_t TCP_MIN_HEADER_SIZE  = 20;
inline constexpr size_t UDP_HEADER_SIZE      = 8;
inline constexpr size_t ICMP_MIN_HEADER_SIZE = 8;

// Header field layout (used by the parsers)
// Byte offsets of each field from the start of its header.
namespace off
{
    namespace eth
    {
        inline constexpr size_t DST            = 0;
        inline constexpr size_t SRC            = 6;
        inline constexpr size_t ETHERTYPE      = 12;
        inline constexpr size_t VLAN_TCI       = 14;   // only if ETHERTYPE == 0x8100
        inline constexpr size_t VLAN_ETHERTYPE = 16;   // the real EtherType, after the tag
    }

    namespace ipv4
    {
        inline constexpr size_t VERSION_IHL = 0;
        inline constexpr size_t DSCP_ECN    = 1;
        inline constexpr size_t TOTAL_LEN   = 2;
        inline constexpr size_t ID          = 4;
        inline constexpr size_t FLAGS_FRAG  = 6;
        inline constexpr size_t TTL         = 8;
        inline constexpr size_t PROTOCOL    = 9;
        inline constexpr size_t CHECKSUM    = 10;
        inline constexpr size_t SRC         = 12;
        inline constexpr size_t DST         = 16;
    }

    namespace arp
    {
        inline constexpr size_t HW_TYPE    = 0;
        inline constexpr size_t PROTO_TYPE = 2;
        inline constexpr size_t HW_LEN     = 4;
        inline constexpr size_t PROTO_LEN  = 5;
        inline constexpr size_t OPCODE     = 6;
        inline constexpr size_t SENDER_MAC = 8;
        inline constexpr size_t SENDER_IP  = 14;
        inline constexpr size_t TARGET_MAC = 18;
        inline constexpr size_t TARGET_IP  = 24;
    }

    namespace ipv6
    {
        inline constexpr size_t VERSION        = 0;
        inline constexpr size_t PAYLOAD_LENGTH = 4;
        inline constexpr size_t NEXT_HEADER    = 6;
        inline constexpr size_t HOP_LIMIT      = 7;
        inline constexpr size_t SRC            = 8;
        inline constexpr size_t DST            = 24;
    }

    namespace tcp
    {
        inline constexpr size_t SRC_PORT    = 0;
        inline constexpr size_t DST_PORT    = 2;
        inline constexpr size_t SEQ         = 4;
        inline constexpr size_t ACK         = 8;
        inline constexpr size_t DATA_OFFSET = 12;
        inline constexpr size_t FLAGS       = 13;
    }

    namespace udp
    {
        inline constexpr size_t SRC_PORT = 0;
        inline constexpr size_t DST_PORT = 2;
        inline constexpr size_t LENGTH   = 4;
    }

    namespace icmp
    {
        inline constexpr size_t TYPE = 0;
        inline constexpr size_t CODE = 1;
    }
}

// Bit layout of packed fields.
inline constexpr unsigned VERSION_SHIFT        = 4;       // version is the high nibble
inline constexpr uint8_t  LOW_NIBBLE_MASK      = 0x0F;    // IHL
inline constexpr uint8_t  IPV4_VERSION         = 4;
inline constexpr uint8_t  IPV6_VERSION         = 6;
inline constexpr uint8_t  IPV4_MIN_IHL         = 5;       // 5 words = 20 bytes
inline constexpr uint8_t  TCP_MIN_DATA_OFFSET  = 5;       // 5 words = 20 bytes
inline constexpr size_t   WORD_SIZE            = 4;       // IHL and TCP data offset count 4-byte words
inline constexpr unsigned DSCP_SHIFT           = 2;       // DSCP is the high 6 bits, ECN the low 2
inline constexpr uint8_t  ECN_MASK             = 0x03;
inline constexpr unsigned IPV4_FLAGS_SHIFT     = 13;      // 3 flag bits above a 13-bit offset
inline constexpr uint16_t IPV4_FRAG_OFFSET_MASK = 0x1FFF;
inline constexpr uint16_t VLAN_ID_MASK         = 0x0FFF;  // low 12 bits of the TCI

inline constexpr uint8_t TCP_FLAG_FIN = 0x01;
inline constexpr uint8_t TCP_FLAG_SYN = 0x02;
inline constexpr uint8_t TCP_FLAG_RST = 0x04;
inline constexpr uint8_t TCP_FLAG_PSH = 0x08;
inline constexpr uint8_t TCP_FLAG_ACK = 0x10;
inline constexpr uint8_t TCP_FLAG_URG = 0x20;

// Which addresses count as "on the LAN" (used by DeviceRegistry)

// IPv4 private / link-local ranges
inline constexpr uint8_t IPV4_PRIVATE_A_FIRST = 10;                 // 10.0.0.0/8
inline constexpr uint8_t IPV4_PRIVATE_B_FIRST = 172;                // 172.16.0.0/12: second byte 16..31,
inline constexpr uint8_t IPV4_PRIVATE_B_MASK  = 0xF0;               //   i.e. high nibble == 0x10
inline constexpr uint8_t IPV4_PRIVATE_B_PREFIX = 0x10;
inline constexpr uint8_t IPV4_PRIVATE_C_FIRST  = 192;               // 192.168.0.0/16
inline constexpr uint8_t IPV4_PRIVATE_C_SECOND = 168;
inline constexpr uint8_t IPV4_LINK_LOCAL_FIRST  = 169;              // 169.254.0.0/16
inline constexpr uint8_t IPV4_LINK_LOCAL_SECOND = 254;

// IPv6 local ranges
inline constexpr uint8_t IPV6_LINK_LOCAL_FIRST         = 0xFE;      // fe80::/10: first byte 0xFE,
inline constexpr uint8_t IPV6_LINK_LOCAL_SECOND_MASK   = 0xC0;      //   top 2 bits of the second byte are 10
inline constexpr uint8_t IPV6_LINK_LOCAL_SECOND_PREFIX = 0x80;
inline constexpr uint8_t IPV6_UNIQUE_LOCAL_FIRST_MASK   = 0xFE;     // fc00::/7: first byte 0xFC or 0xFD
inline constexpr uint8_t IPV6_UNIQUE_LOCAL_FIRST_PREFIX = 0xFC;

#endif
