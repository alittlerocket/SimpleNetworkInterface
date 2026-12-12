#include "CaptureSession.hpp"

#include <algorithm>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <pcap/dlt.h>
#include <string>
#include <pcap/pcap.h>

/*
    @abstract: Handler passed to CaptureSession. It is called once per captured
        packet. For now it just dumps metadata and the first 16 bytes.

    @param header : metadata about the captured packet (timestamp, lengths).
    @param packet : raw packet bytes. Only valid for the duration of this call.
*/
void print_packet(const pcap_pkthdr& header, const unsigned char* packet)
{
    const int bytes_to_print = std::min(static_cast<int>(header.caplen), 16);

    std::cout << "\nTimestamp: "
              << header.ts.tv_sec << '.'
              << std::setw(6) << std::setfill('0') << header.ts.tv_usec
              << '\n';

    // # of bytes actually captured and available in buffer
    std::cout << "Captured length: " << header.caplen << " bytes\n";

    // original packet length as reported by the capture mechanism
    std::cout << "Original length: " << header.len << " bytes\n";

    for (int i = 0; i < bytes_to_print; i++)
    {
        std::cout << std::hex
                  << std::setw(2)
                  << std::setfill('0')
                  << static_cast<int>(packet[i])
                  << ' ';
    }
    std::cout << std::dec << std::setfill(' ') << '\n';
}

int main(int argc, char* argv[])
{
    char error_buffer[PCAP_ERRBUF_SIZE]{};

    pcap_t* handle = pcap_open_live(
        "wlan0",
        262144,
        1,
        100,
        error_buffer
    );

    if (pcap_datalink(handle) != DLT_EN10MB)
    {
        std::cerr << "Not Ethernet" << std::endl;
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

// int main(int argc, char* argv[])
// {
//     // pcap_findalldevs expects a pointer to an error buffer.
//     char error_buffer[PCAP_ERRBUF_SIZE]{};

//     // discover all available network interfaces
//     pcap_if_t* interfaces = nullptr;
//     if (pcap_findalldevs(&interfaces, error_buffer) == -1)
//     {
//         std::cerr << error_buffer << '\n';
//         return 1;
//     }

//     for (pcap_if_t* dev = interfaces; dev != nullptr; dev = dev->next)
//     {
//         std::cout << dev->name;
//         if (dev->description)
//         {
//             std::cout << " - " << dev->description;
//         }
//         else
//         {
//             std::cout << " - " << "No desc data available";
//         }
//         std::cout << '\n';
//     }

//     // cli-arguments and cleanup
//     if (argc < 2)
//     {
//         std::cout << "\nUsage: " << argv[0] << " <interface>\n";
//         pcap_freealldevs(interfaces);
//         return 0;
//     }
//     const std::string interface_name = argv[1];

//     // freeing here because we don't need them.
//     pcap_freealldevs(interfaces);

//     try
//     {
//         // Here we can decide how we handle the packets.
//         CaptureSession session(interface_name, print_packet);

//         // doing the packet callbacks.
//         session.start_loop(10);
//     }
//     catch (const std::exception& e)
//     {
//         std::cerr << e.what() << '\n';
//         return 1;
//     }

//     return EXIT_SUCCESS;
// }