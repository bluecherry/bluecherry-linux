/**
 * @file bclite_tls.h
 * @author Daan Pape <daan@dptechnics.com>
 * @brief Internal TLS/crypto backend interface of the BlueCherry lite library.
 * @version 1.0.0
 * @date 2026-12-18
 * @copyright Copyright (c) 2026 DPTechnics BV
 *
 * This program is free software: you can redistribute it and/or modify it under the terms of the
 * GNU Lesser General Public License as published by the Free Software Foundation, either version 3
 * of the License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
 * even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License along with this program.
 * If not, see <https://www.gnu.org/licenses/lgpl-3.0.html>.
 *
 * The library core (bclite.c) only talks to the DTLS and crypto layer through the functions
 * declared here. Exactly one backend implementation is compiled in, selected with the CMake option
 * BCLITE_TLS_BACKEND:
 *  - bclite_tls_openssl.c: OpenSSL 3.x
 *  - bclite_tls_mbedtls.c: mbedTLS 3.6.x
 *
 * Both backends must produce and accept the same on-disk formats so a device keeps its identity
 * when the firmware switches backend:
 *  - private key: unencrypted PKCS#8 PEM ("-----BEGIN PRIVATE KEY-----"), EC P-256.
 *  - certificate: X.509 PEM ("-----BEGIN CERTIFICATE-----").
 *  - CSR: DER, subject C=BE,CN=<typeId>.<devId>, signed with ECDSA-SHA256.
 */

#ifndef BCLITE_TLS_H
#define BCLITE_TLS_H

#include "bclite.h"

#include <stdio.h>
#include <sys/socket.h>

#ifdef BC_LOG_ENABLE
#define BC_LOGE(fmt, ...) fprintf(stderr, "ERROR [BlueCherry]: " fmt "\n", ##__VA_ARGS__)
#define BC_LOGW(fmt, ...) fprintf(stderr, "WARN  [BlueCherry]: " fmt "\n", ##__VA_ARGS__)
#define BC_LOGI(fmt, ...) fprintf(stdout, "INFO  [BlueCherry]: " fmt "\n", ##__VA_ARGS__)
#define BC_LOGD(fmt, ...) fprintf(stdout, "DEBUG [BlueCherry]: " fmt "\n", ##__VA_ARGS__)
#else
#define BC_LOGE(fmt, ...)
#define BC_LOGW(fmt, ...)
#define BC_LOGI(fmt, ...)
#define BC_LOGD(fmt, ...)
#endif

/**
 * @brief Keep the backend functions out of the exported symbols of the shared library.
 */
#define BC_TLS_INTERNAL __attribute__((visibility("hidden")))

/**
 * @brief Create a new DTLS client context.
 *
 * Creates the backend context configured for DTLS client operation with peer certificate
 * verification enabled. No credentials are loaded yet.
 *
 * @return The new context or NULL on failure.
 */
BC_TLS_INTERNAL struct bluecherry_tls* _bluecherry_tls_new(void);

/**
 * @brief Free a DTLS client context.
 *
 * Frees the session (if any), the context and all loaded certificates and keys.
 *
 * @param tls The context to free, may be NULL.
 *
 * @return None.
 */
BC_TLS_INTERNAL void _bluecherry_tls_free(struct bluecherry_tls* tls);

/**
 * @brief Load CA and optional device credentials into the context.
 *
 * Parses a PEM CA chain (may contain multiple certificates) into the trust store. If devCert and
 * devKey are provided they are also loaded and configured for mutual TLS.
 *
 * @param tls The context.
 * @param caCert Pointer to the CA certificate chain in PEM format.
 * @param devCert Pointer to the device certificate in PEM format, or NULL.
 * @param devKey Pointer to the device private key in PEM format, or NULL.
 *
 * @return true if the configuration was successful, false otherwise.
 */
BC_TLS_INTERNAL bool _bluecherry_tls_configure_credentials(struct bluecherry_tls* tls,
                                                           const char* caCert,
                                                           const char* devCert,
                                                           const char* devKey);

/**
 * @brief Perform the DTLS handshake over a connected UDP socket.
 *
 * Creates a new session on top of sock and drives the handshake (with DTLS retransmits) for at
 * most SSL_HANDSHAKE_TIMEOUT_SEC seconds. The server certificate is verified against the CA chain
 * and host. Afterwards reads block for at most BLUECHERRY_SSL_READ_TIMEOUT ms. The socket stays
 * owned by the caller.
 *
 * @param tls The context.
 * @param sock The connected UDP socket.
 * @param addr The peer address the socket is connected to.
 * @param host The hostname of the server, used for SNI and certificate verification.
 *
 * @return true if the handshake succeeded, false otherwise.
 */
BC_TLS_INTERNAL bool _bluecherry_tls_connect(struct bluecherry_tls* tls, int sock,
                                             const struct sockaddr* addr, const char* host);

/**
 * @brief Free the current DTLS session without touching the credentials.
 *
 * @param tls The context, may be NULL.
 *
 * @return None.
 */
BC_TLS_INTERNAL void _bluecherry_tls_close(struct bluecherry_tls* tls);

/**
 * @brief Read up to len bytes from the DTLS session.
 *
 * Blocks for at most BLUECHERRY_SSL_READ_TIMEOUT ms.
 *
 * @param tls The context.
 * @param buf Pointer to a buffer to read the results in.
 * @param len The maximum number of bytes to read.
 *
 * @return Bytes read (>0), 0 on read timeout (caller should retry), -1 on a fatal error.
 */
BC_TLS_INTERNAL int _bluecherry_tls_read(struct bluecherry_tls* tls, unsigned char* buf,
                                         size_t len);

/**
 * @brief Write a buffer to the DTLS session.
 *
 * Retries on transient want-read/want-write conditions.
 *
 * @param tls The context.
 * @param buf Pointer to the buffer to write.
 * @param len The length of the data to write.
 *
 * @return Bytes written (>0) or -1 on a fatal error.
 */
BC_TLS_INTERNAL int _bluecherry_tls_write(struct bluecherry_tls* tls, const unsigned char* buf,
                                          size_t len);

/**
 * @brief Generate a P-256 key pair and a CSR for ZTP.
 *
 * Generates an EC P-256 key pair, serialises the private key as PKCS#8 PEM in pkeyPem and builds
 * a CSR with subject C=BE,CN=<commonName>, signed with ECDSA-SHA256, in DER format in csrDer.
 *
 * @param commonName The CN of the CSR subject.
 * @param pkeyPem Output buffer for the 0-terminated PEM private key.
 * @param pkeyPemSize The size of pkeyPem.
 * @param csrDer Output buffer for the DER encoded CSR.
 * @param csrDerSize The size of csrDer.
 * @param csrDerLen Output pointer for the length of the DER encoded CSR.
 *
 * @return true on success, false otherwise.
 */
BC_TLS_INTERNAL bool _bluecherry_tls_gen_key_and_csr(const char* commonName, char* pkeyPem,
                                                     size_t pkeyPemSize, unsigned char* csrDer,
                                                     size_t csrDerSize, size_t* csrDerLen);

/**
 * @brief Convert a DER encoded certificate to PEM.
 *
 * The certificate is parsed first so that only a valid certificate is ever stored.
 *
 * @param der The DER encoded certificate.
 * @param derLen The length of der.
 * @param pem Output buffer for the 0-terminated PEM certificate.
 * @param pemSize The size of pem.
 *
 * @return true on success, false otherwise.
 */
BC_TLS_INTERNAL bool _bluecherry_tls_der_cert_to_pem(const unsigned char* der, size_t derLen,
                                                     char* pem, size_t pemSize);

#endif
