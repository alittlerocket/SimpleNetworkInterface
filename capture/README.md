# capture

The C++ capture agent. It listens on a network interface (the switch's mirror port),
decodes packets and keeps per-device traffic counts.

## Build

Requires Conan 2 and CMake 3.20+. Run from this folder:

```sh
conan install . --build=missing
cmake --preset conan-release
cmake --build --preset conan-release
```

The binary is `build/Release/NetworkAnalyzer`.

## Run

Capturing needs root or the `CAP_NET_RAW` capability:

```sh
sudo ./build/Release/NetworkAnalyzer <interface> <packet count>
```
