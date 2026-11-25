#include <cstdlib>
#include <iostream>
#include <iomanip>
#include <pcap/pcap.h>


/*
    @abstract: Libpcap will call this function whenever a packet is captured.
        It's purpose is to deconstruct the packet data and process them. AKA, print out
        bytes in this case.

    @param unsigned char* : user defined data that we pass to the callback.
    @param const pcap_pkthdr* header : struct with metadata about the captured packet.
    @param const unsigned char* packet : packet data
*/
void packet_callback(
    unsigned char*,
    const pcap_pkthdr* header,
    const unsigned char* packet
)
{
    // Just a dump function. It also caps the printed output to 16 bytes.
    const int bytes_to_print = std::min(
        static_cast<int>(header->caplen),
        16
    );

    std::cout << "\nTimestamp: "
            << header->ts.tv_sec
            << "."
            << header->ts.tv_usec
            << '\n';

    // # of bytes actually captured and available in buffer
    std::cout << "Captured length: "
            << header->caplen
            << " bytes\n";

    // original pcaket length as reported by the capture mechanism
    std::cout << "Original length: "
            << header->len
            << " bytes\n";

    for (int i = 0 ; i < bytes_to_print; i++)
    {
        std::cout << std::hex // set stream to hex
            << std::setw(2)
            << std::setfill('0')
            << static_cast<int>(packet[i])
            << ' ';
    }
    std::cout << std::dec << '\n'; // set stream back to decimal


}

int main(int argc, char* argv[])
{
    // We do this because pcap_findalldevs expects a ptr to the error buffer.
    char error_buffer[PCAP_ERRBUF_SIZE]{};

    // discover all available network interfaces
    pcap_if_t* interfaces = nullptr;
    if (pcap_findalldevs(&interfaces, error_buffer) == -1) // gets all interfaces we can discover
    {
        std::cerr << error_buffer << '\n';
        return 1;
    }

    for (pcap_if_t* interface = interfaces;
        interface != nullptr;
        interface = interface->next)
    {
        std::cout << interface->name;
        if (interface->description)
        {
            std::cout << " - " << interface->description;
        }
        else 
        {
            std::cout << " - " << "No desc data available";
        }
        std::cout << '\n';
    }

    // cli-arguments and cleanup
    if (argc < 2)
    {
        std::cout << "\nUsage: " << argv[0]
            << " <interface>\n";
        pcap_freealldevs(interfaces);
        return 0;
    }
    const std::string interface_name = argv[1];

    // opening the capture session
    pcap_t* handle = pcap_open_live(
        interface_name.c_str(), // device
        262144, // snaplen
        1, // promisc mode on, aka any packet u can capture that isn't addressed to our device will show
        100, // to_ms
        error_buffer // errbuf
    );

    // What if it failed?
    if (handle == nullptr)
    {
        std::cerr << "Failed to open interface: "
                << error_buffer << '\n';

        pcap_freealldevs(interfaces);
        return 1;
    }

    std::cout << "\nListening on "
          << interface_name
          << "...\n";


    switch (pcap_loop(handle, 10, packet_callback, nullptr )) 
    {
        case 0: 
            std::cout << "Done\n"; 
            break;

        case PCAP_ERROR_BREAK:
            std::cout << "Break was called to terminate loop\n";
            break;

        case PCAP_ERROR_NOT_ACTIVATED:
            std::cout << "Capture Handle was not activated\n";
            break;

        case PCAP_ERROR:
            std::cerr << "Capture error: "
                    << pcap_geterr(handle) << '\n';
            break;

        default:
            std::cerr << "Unexpected return value.\n";
            break;  
    }

    pcap_close(handle);
    pcap_freealldevs(interfaces);

    return EXIT_SUCCESS;
}