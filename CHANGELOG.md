# BlueCherry library for linux changelog

## Unreleased

### Features
 - mbedTLS 3.6 backend, selected with the `BCLITE_TLS_BACKEND` CMake option (default: OpenSSL).
 - OpenWrt package variant `bluecherry-lite-mbedtls`.
 - The TLS state in `bclite.h` is opaque, the header no longer includes OpenSSL headers.
 - ZTP identifies the device by its label MAC, the device tree's `label-mac-device`, falling back to the first network interface on systems without one. Devices are registered in BlueCherry with the MAC printed on their label.

### Bug Fixes
 - The ZTP socket and TLS context are released after provisioning instead of leaking.

## [V1.0.0](https://github.com/bluecherry/bluecherry-linux/releases/tag/v1.0.0)

### Features
 - Initial release

### Bug Fixes
- None