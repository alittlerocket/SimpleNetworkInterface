#include <functional>
#include <string>
#include <pcap/pcap.h>

class CaptureSession
{
    public:
        using PacketHandler = std::function<void(const pcap_pkthdr&, const unsigned char*)>;

        CaptureSession(
            const std::string interface,
            PacketHandler packet_handler,
            int snaplen = 262144,
            int promiscMode = 0,
            int delayMs = 100    
        ); 
        ~CaptureSession();

        void open_capture();

        void set_handler(PacketHandler packet_handler);

        void start_loop(int packet_count = 10);

    private: 
        pcap_t* _handle; // Handle when opening the capture session
        char error_buffer[PCAP_ERRBUF_SIZE]{}; // errbuf

        PacketHandler _packet_handler;

        const std::string _interface; 
        int _snaplen, _promiscMode, _delayMs;
};