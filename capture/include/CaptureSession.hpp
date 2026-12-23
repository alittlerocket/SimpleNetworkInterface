#ifndef CAPTURE_SESSION_HPP
#define CAPTURE_SESSION_HPP

#include <functional>
#include <string>
#include <pcap/pcap.h>

class CaptureSession
{
    public:
        // Allowing the user to choose how to handle the function.
        using PacketHandler = std::function<void(const pcap_pkthdr&, const unsigned char*)>;

        CaptureSession(
            const std::string interface,
            PacketHandler packet_handler,
            int snaplen = 262144,
            int promiscMode = 0,
            int delayMs = 100    
        ); 
        ~CaptureSession();

        // the function that allows user to set said function.
        void set_handler(PacketHandler packet_handler);

        // start looping through the packets.
        void start_loop(int packet_count = 10);

    private:
        // creates the session.
        void open_capture();

        pcap_t* _handle; // Handle when opening the capture session
        char error_buffer[PCAP_ERRBUF_SIZE]{}; // errbuf

        PacketHandler _packet_handler;

        // network interface
        const std::string _interface;

        // pcap open live inputs
        int _snaplen, _promiscMode, _delayMs;
};

#endif