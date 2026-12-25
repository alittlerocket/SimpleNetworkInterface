#ifndef DEVICE_REGISTRY_HPP
#define DEVICE_REGISTRY_HPP

#include "Address.hpp"
#include "Device.hpp"
#include "PacketTypes.hpp"
#include <unordered_map>

class DeviceRegistry
{
    public:
        DeviceRegistry() {};
        ~DeviceRegistry() {};
        
        // Updates the internal structure from packet data
        // might eventualy write an API agent for this.
        void observe(const ParsedPacket& pkt);

        // Call after flushing the window counters to the database.
        void reset_windows();

        std::unordered_map<MacAddress, Device, MacAddress::Hash> _devices;

    private:
        // Finds the device for this MAC, adding it (first seen = now) if it's new.
        Device& get_or_add(const MacAddress& mac, const timeval& now);
};

#endif