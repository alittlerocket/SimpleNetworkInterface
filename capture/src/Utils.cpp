#include "Utils.hpp"
#include <algorithm>
#include <cctype>

namespace util
{
    bool isDigits(const std::string& s) {
        return !s.empty() && std::all_of(s.begin(), s.end(),
            [](unsigned char c) { return std::isdigit(c); });
    }
}