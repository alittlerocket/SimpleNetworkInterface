#include <CaptureSession.hpp>
#include <iostream>


CaptureSession::CaptureSession(
    const std::string interface, 
    PacketHandler packet_handler,
    int snaplen, 
    int promiscMode, 
    int delayMs    
) : _interface(interface), _packet_handler(std::move(packet_handler)), 
    _snaplen(snaplen), _promiscMode(promiscMode), _delayMs(delayMs) 
{
    open_capture();
};

CaptureSession::~CaptureSession()
{
    if (_handle)
    {
        pcap_close(_handle);
    }
}

void CaptureSession::open_capture()
{
    _handle = pcap_open_live(
        _interface.c_str(), 
        _snaplen,
        _promiscMode,
        _delayMs,
        error_buffer
    );

    if (!_handle)
    {
        throw std::runtime_error(
            "Failed to open interface '" + _interface + "': " + error_buffer);
    }
}

void CaptureSession::start_loop(int packet_count)
{
    std::cout << "\nListening on " << _interface << "...\n";

    int captured = 0;

    while (packet_count <= 0 || captured < packet_count)
    {
        pcap_pkthdr* header = nullptr;
        const unsigned char* packet = nullptr;

        switch (pcap_next_ex(_handle, &header, &packet))
        {
            case PCAP_ERROR_BREAK:
                std::cout << "Break was called to terminate loop\n";
                return;

            case PCAP_ERROR_NOT_ACTIVATED:
                std::cout << "Capture Handle was not activated\n";
                return;

            case PCAP_ERROR:
                std::cerr << "Capture error: "
                        << pcap_geterr(_handle) << '\n';
                return;

            case 1:
                _packet_handler(*header, packet);
                ++captured;
                break;
            
            case 0:
            default:
                break;
        }
    }

    std::cout << "Done\n";
}