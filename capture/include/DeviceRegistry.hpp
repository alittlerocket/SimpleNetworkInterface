#ifndef DEVICE_REGISTRY_HPP
#define DEVICE_REGISTRY_HPP

#include "Address.hpp"
#include "Device.hpp"
#include "PacketTypes.hpp"
#include <unordered_map>

class DeviceRegistry
{
    using DeviceMap = std::unordered_map<MacAddress, Device, MacAddress::Hash>;

    public:
        DeviceRegistry() {};
        ~DeviceRegistry() {};
        
        // Updates the internal structure from packet data
        // might eventualy write an API agent for this.
        void observe(const ParsedPacket& pkt);

        // Call after flushing the bucket counters to the database.
        void reset_buckets();
        
        // getter for _devices
        const DeviceMap& get_devices() const;

    private:
        // simple emplace method for inserting an entry to the _devices dict.
        Device& get_or_add(const MacAddress& mac, const timeval& now);

        DeviceMap _devices;
};

#endif