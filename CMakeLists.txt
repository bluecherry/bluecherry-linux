# Copyright (c) 2026 DPTechnics BV
#
# This program is free software: you can redistribute it and/or modify it under
# the terms of the GNU Lesser General Public License as published by the Free
# Software Foundation, either version 3 of the License, or (at your option) any
# later version.
#
# This program is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
# FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public License for more
# details.
#
# You should have received a copy of the GNU Lesser General Public License along
# with this program. If not, see <https://www.gnu.org/licenses/lgpl-3.0.html>.
#
# Author: Daan Pape <daan@dptechnics.com>

cmake_minimum_required(VERSION 3.21)
project(bluecherry-lite LANGUAGES C)

set(BCLITE_TLS_BACKEND "openssl" CACHE STRING "TLS/crypto backend: openssl or mbedtls")
set_property(CACHE BCLITE_TLS_BACKEND PROPERTY STRINGS openssl mbedtls)

find_package(Threads REQUIRED)

if(BCLITE_TLS_BACKEND STREQUAL "openssl")
    find_package(OpenSSL REQUIRED)
    message(STATUS "Using OpenSSL ${OPENSSL_VERSION}")
    set(TLS_SOURCES src/bclite_tls_openssl.c)
    set(TLS_LIBRARIES OpenSSL::SSL OpenSSL::Crypto)
elseif(BCLITE_TLS_BACKEND STREQUAL "mbedtls")
    # mbedTLS 3.6 (e.g. OpenWrt 25.12) built with MBEDTLS_SSL_PROTO_DTLS.
    find_path(MBEDTLS_INCLUDE_DIR mbedtls/ssl.h REQUIRED)
    find_library(MBEDTLS_LIBRARY mbedtls REQUIRED)
    find_library(MBEDX509_LIBRARY mbedx509 REQUIRED)
    find_library(MBEDCRYPTO_LIBRARY mbedcrypto REQUIRED)
    file(STRINGS "${MBEDTLS_INCLUDE_DIR}/mbedtls/build_info.h" MBEDTLS_VERSION_LINE
         REGEX "^#define[ \t]+MBEDTLS_VERSION_STRING[ \t]+\"[0-9.]+\"")
    string(REGEX REPLACE ".*\"([0-9.]+)\".*" "\\1" MBEDTLS_VERSION "${MBEDTLS_VERSION_LINE}")
    if(NOT MBEDTLS_VERSION OR MBEDTLS_VERSION VERSION_LESS 3.6)
        message(FATAL_ERROR "mbedTLS 3.6 or newer is required, found '${MBEDTLS_VERSION}'")
    endif()
    message(STATUS "Using mbedTLS ${MBEDTLS_VERSION}")
    set(TLS_SOURCES src/bclite_tls_mbedtls.c)
    set(TLS_LIBRARIES ${MBEDTLS_LIBRARY} ${MBEDX509_LIBRARY} ${MBEDCRYPTO_LIBRARY})
else()
    message(FATAL_ERROR "Unknown BCLITE_TLS_BACKEND '${BCLITE_TLS_BACKEND}', use openssl or mbedtls")
endif()

set(SOURCES
    src/bclite.c
    ${TLS_SOURCES}
)

option(BC_LOG_ENABLE "Enable BlueCherry logging" ON)

add_library(bluecherry-lite SHARED ${SOURCES})

set_target_properties(bluecherry-lite PROPERTIES C_STANDARD 99 C_EXTENSIONS ON)
target_compile_options(bluecherry-lite PRIVATE -Wall -Wextra)

if(BC_LOG_ENABLE)
    target_compile_definitions(bluecherry-lite PRIVATE BC_LOG_ENABLE=1)
endif()

file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/include/bluecherry)
file(CREATE_LINK
    ${CMAKE_CURRENT_SOURCE_DIR}/inc/bclite.h
    ${CMAKE_CURRENT_BINARY_DIR}/include/bluecherry/bclite.h
    SYMBOLIC)

target_include_directories(bluecherry-lite
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/inc
)
if(BCLITE_TLS_BACKEND STREQUAL "mbedtls")
    target_include_directories(bluecherry-lite PRIVATE ${MBEDTLS_INCLUDE_DIR})
endif()
target_link_libraries(bluecherry-lite ${TLS_LIBRARIES} Threads::Threads)

install(TARGETS bluecherry-lite DESTINATION lib)

install(FILES "inc/bclite.h" DESTINATION "include/bluecherry" COMPONENT Headers)
