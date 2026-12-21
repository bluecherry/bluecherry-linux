# BlueCherry library for linux changelog

## Unreleased

### Features
 - mbedTLS 3.6 backend, selected with the `BCLITE_TLS_BACKEND` CMake option (default: OpenSSL).
 - OpenWrt package variant `bluecherry-lite-mbedtls`.
 - The TLS state in `bclite.h` is opaque, the header no longer includes OpenSSL headers.
 - ZTP identifies the device by its label MAC, the device tree's `label-mac-device`, falling back to the first network interface on systems without one. Devices are registered in BlueCherry with the MAC printed on their label.

### Bug Fixes
 - The ZTP socket and TLS context are released after provisioning instead of leaking.
 - The reconnect backoff is reset by a successful sync instead of a successful handshake. A server that accepts the handshake and then closes the session was reconnected to twice per second, it now backs off to every 30 s.

## [V1.0.0](https://github.com/bluecherry/bluecherry-linux/releases/tag/v1.0.0)

### Features
 - Initial release

### Bug Fixes
- None