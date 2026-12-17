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
    int num_packets = std::stoi(argv[2]);

    auto handler = [](const pcap_pkthdr& header, const unsigned char* packet)
    {
        if (const auto pkt = parse_packet(header, packet))
        {
            std::cout << summarize_packet(*pkt) << '\n';
        }
    };

    CaptureSession session(interface_name, handler);

    session.start_loop(num_packets);

    return EXIT_SUCCESS;
}