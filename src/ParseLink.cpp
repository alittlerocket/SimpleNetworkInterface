#include <ParseLink.hpp>

std::optional<LinkResult> parse_link_layer(
    LinkType type, const uint8_t* data, size_t len
)
{
    switch (type)
    {
        case LinkType::Ethernet:
            // parse ethernet
            break;
        
        case LinkType:: LinuxSll:
            // parse linux sll
            break;

        default:
            // unknown
            break;
    }
}