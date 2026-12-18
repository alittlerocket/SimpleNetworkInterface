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

    
        std::unordered_map<MacAddress, Device, MacAddress::Hash> _devices;
};

#endif