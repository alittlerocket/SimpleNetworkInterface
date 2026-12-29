#include "DeviceRegistry.hpp"
#include "Utils.hpp"
#include <Format.hpp>
#include <Parsers.hpp>
#include <CaptureSession.hpp>
#include <cstdlib>
#include <iostream>

int main(int argc, char* argv[])
{
    if (argc < 3) {
        std::cerr << "Usage: NetworkAnalyzer [interface_name] [num packets]" << std::endl;
        return EXIT_FAILURE;
    }

    std::string interface_name = argv[1];
    if (!util::isDigits(argv[2]))
    {
        std::cerr << "Error: Network Analyzer expects an integer for [num packets]" << std::endl;
        return EXIT_FAILURE;
    }
    int num_packets = std::stoi(argv[2]);

    DeviceRegistry dr; 
    auto handler = [&dr](const pcap_pkthdr& header, const unsigned char* packet)
    {
        if (const auto pkt = parse_packet(header, packet))
        {
            std::cout << summarize_packet(*pkt) << '\n';
            dr.observe(*pkt);
        }
    };

    CaptureSession session(interface_name, handler);

    session.start_loop(num_packets);

    std::cout << "\nDEVICE LIST" << std::endl;
    for (auto& d : dr.get_devices())
    {
        std::cout << d.first.to_string() << std::endl;
    }

    return EXIT_SUCCESS;
}