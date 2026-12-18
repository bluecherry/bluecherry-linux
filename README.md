# BlueCherry library linux

## Overview

The [BlueCherry](https://www.bluecherry.io) platform is used to securely and efficiently connect IoT
devices to the internet. The main functions of the platform are:
 - The routing and translation of data from the device to the data consumer (end user or API)
 - The management of device firmware through secure over-the-air firmware updates
 - Notifications via email, SMS, virtual phone-call or push-notifications
 - Fleet managment through an intuitive web interface which is multi-tenant
 - Management of all stake-holders in IoT: device manufacturer, dealers, installers and end-users
 - Data storage and backup, both in the cloud as on-premise
 - Remote access of web interfaces and shells without port-forwarding, dynamic DNS or open ports
 - BYOS (Bring Your Own Stack) business logic and UI hosting for MCU or low bandwith devices
 - Customisation of the interface with your colors, logo and domain name
 - Possibility of running the platform via browser enabled native smartphone applications
 - Full separation of the UI and the API
 - Full compliance with the requirements of GDPR and CRA legislation

The above functionality list is non-exhaustive and the platform is in continuous development. 
Because the platform is built from the ground up by our engineering team in Belgium, Europe, we can 
easily handle feature requests and/or special customization if required. 

This library is used to communicate as a BlueCherry Lite device to the platform. The underlying
protocol is CoAP + DTLS but on the application level it looks as if you are talking MQTT.
This makes programming your application very straigtforward while making it very low bandwith
and compatible with high latency links.

## Getting started

### Add the dependency

The library is built with CMake and needs a TLS library with DTLS 1.2 support. Two backends are
available, selected with the `BCLITE_TLS_BACKEND` CMake option:

| Backend             | `BCLITE_TLS_BACKEND` | Requirement                                      |
|---------------------|----------------------|--------------------------------------------------|
| OpenSSL (default)   | `openssl`            | OpenSSL 3.x built with DTLS                      |
| mbedTLS             | `mbedtls`            | mbedTLS 3.6 or newer with `MBEDTLS_SSL_PROTO_DTLS` |

```sh
cmake -S . -B build                               # OpenSSL backend
cmake -S . -B build -DBCLITE_TLS_BACKEND=mbedtls  # mbedTLS backend
cmake --build build
```

Both backends store the device private key as unencrypted PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`)
and the device certificate as PEM, so a device provisioned with one backend keeps its identity
after a firmware update that switches to the other backend.

#### OpenWrt

Copy `Makefile.openwrt` as `Makefile` into a package directory of your OpenWrt tree. It provides
two variants of the library:

 - `bluecherry-lite`: OpenSSL backend, depends on `+libopenssl` (which must be built with
   `CONFIG_OPENSSL_WITH_DTLS=y`).
 - `bluecherry-lite-mbedtls`: mbedTLS backend, depends on `+libmbedtls`. Use this on images
   without OpenSSL, such as the default OpenWrt 25.12 images.

Only one variant can be installed at a time. Applications should depend on the variant they want,
e.g. `DEPENDS:=+bluecherry-lite-mbedtls`.


### Connect to the platform

After registering on the BlueCherry platform you will receive a device certificate. With this unique
certificate you can connect your device to the platform after you have a network connection. Connecting
to the platform is now done in only a few lines of code:

```C
void msg_handler(uint8_t topic, uint16_t len, const uint8_t *data, void *args)
{
  printf("Received MQTT message of length %d on topic %02X: %.*s", len, topic, len, data);
}

bluecherry_init(device_cert, device_key, msg_handler, NULL, true);

while(true) {
  bluecherry_publish(0x84, strlen("Hello World") + 1, (const uint8_t*) "Hello World");
  struct timespec ts = {
    .tv_sec = 5,
    .tv_nsec = 0
  };
  thrd_sleep(&ts, NULL);
}
```

As you see the only thing that differs from regular MQTT is that topics are represented as a single
byte instead of a string. The BlueCherry platform maps this byte to a topic string which also
contains your device id. This way you save huge amounts of data. For example:

 - Topic `0x84` -> `typeid01/lsiv983s/sensordata/temperature`

The device id is `typeid01/lsiv983s` and byte `0x84` maps to topic `/sensordata/temperature`. This
means that sending a 4B float to this topic would only consume 5 bytes (the topic byte + the 4B 
floating point) instead of 44B (the 40B of the topic string + the 4B floating point). Especially on
paid cellular plains this is a huge win.

## Licence 

The library is published under the 'GNU LESSER GENERAL PUBLIC LICENSE'. The full license text can 
be read [here](license.md).

## Roadmap

On the roadmap for this library is the following:
 - Implement the OTA functionality
 - Implement the ZTP functionality
 - Implement the session resumption functionality after deep sleep
 - Implement topic synchronisation.