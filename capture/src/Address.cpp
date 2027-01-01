#include <Address.hpp>

#include <algorithm>
#include <cstdio>
#include <sstream>

Delivery MacAddress::delivery() const
{
    if (std::all_of(begin(), end(), [](uint8_t b) { return b == MAC_BROADCAST_OCTET; }))
        return Delivery::Broadcast;
    return ((*this)[0] & MAC_GROUP_BIT) ? Delivery::Multicast : Delivery::Unicast;
}

std::string MacAddress::to_string() const
{
    const auto& mac = *this;
    char buf[18];   // 17 characters + terminating null
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

std::string Ipv4Address::to_string() const
{
    const auto& ip = *this;
    char buf[16];   // "255.255.255.255" + terminating null
    std::snprintf(buf, sizeof(buf), "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
    return buf;
}

std::string Ipv6Address::to_string() const
{
    const auto& ip = *this;
    // Eight 16-bit groups in hex. The "::" shorthand is skipped for simplicity.
    std::ostringstream os;
    os << std::hex;
    for (size_t i = 0; i < IPV6_GROUPS; ++i)
    {
        if (i != 0) os << ':';
        os << ((ip[2 * i] << 8) | ip[2 * i + 1]);
    }
    return os.str();
}
