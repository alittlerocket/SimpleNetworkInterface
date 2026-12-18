#ifndef DEVICE_HPP
#define DEVICE_HPP

#include "Address.hpp"
#include <string>
#include <sys/time.h>

struct Device
{
    // mac address of the device
    MacAddress mac{};

    // user chosen name
    std::string label;

    // capture timestamps (seconds + microseconds) of when it was first seen / last seen
    timeval first_seen{}, last_seen{};

    // how many packets/bytes total
    size_t packet_count, byte_count;
};

#endif