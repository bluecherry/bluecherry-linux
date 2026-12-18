/**
 * @file bclite_tls_mbedtls.c
 * @author Daan Pape <daan@dptechnics.com>
 * @brief mbedTLS implementation of the BlueCherry lite DTLS and crypto backend.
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
 * This backend targets mbedTLS 3.6 (e.g. OpenWrt 25.12) and mirrors the choices of the OpenSSL
 * backend: DTLS 1.2 client with required server certificate verification (CA chain + hostname),
 * EC P-256 device keys stored as unencrypted PKCS#8 PEM and an ECDSA-SHA256 signed CSR with
 * subject C=BE,CN=<typeId>.<devId>.
 */

#include "bclite_tls.h"

#include <poll.h>

#include <mbedtls/build_info.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/x509_csr.h>
#include <mbedtls/pk.h>
#include <mbedtls/ecp.h>
#include <mbedtls/oid.h>
#include <mbedtls/asn1write.h>
#include <mbedtls/pem.h>
#include <mbedtls/base64.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/platform_util.h>
#if defined(MBEDTLS_PSA_CRYPTO_C)
#include <psa/crypto.h>
#endif

#if MBEDTLS_VERSION_NUMBER < 0x03060000
#error "The BlueCherry mbedTLS backend requires mbedTLS 3.6 or newer"
#endif

#if !defined(MBEDTLS_SSL_PROTO_DTLS) || !defined(MBEDTLS_SSL_CLI_C) ||                           \
    !defined(MBEDTLS_ECP_C) || !defined(MBEDTLS_ECP_DP_SECP256R1_ENABLED) ||                      \
    !defined(MBEDTLS_X509_CSR_WRITE_C) || !defined(MBEDTLS_PEM_WRITE_C) ||                        \
    !defined(MBEDTLS_CTR_DRBG_C) || !defined(MBEDTLS_ENTROPY_C)
#error "mbedTLS must be built with DTLS client, ECP P-256, CSR/PEM write and CTR-DRBG support"
#endif

/**
 * @brief The PEM header and footer of an unencrypted PKCS#8 private key, as written by OpenSSL.
 */
#define BC_PEM_PKCS8_BEGIN "-----BEGIN PRIVATE KEY-----\n"
#define BC_PEM_PKCS8_END   "-----END PRIVATE KEY-----\n"

/**
 * @brief The PEM header and footer of an X.509 certificate.
 */
#define BC_PEM_CERT_BEGIN "-----BEGIN CERTIFICATE-----\n"
#define BC_PEM_CERT_END   "-----END CERTIFICATE-----\n"

/**
 * @brief The size of the scratch buffer used to build DER structures (key, CSR).
 */
#define BC_DER_BUF_SIZE 1024

/**
 * @brief Random number generator state.
 */
typedef struct {
  mbedtls_entropy_context entropy;
  mbedtls_ctr_drbg_context drbg;
} _bluecherry_tls_rng_t;

/**
 * @brief DTLS retransmission timer state, see mbedtls_ssl_set_timer_cb().
 */
typedef struct {
  /**
   * @brief The time the timer was started, in ms on the monotonic clock.
   */
  int64_t start_ms;

  /**
   * @brief The intermediate delay in ms.
   */
  uint32_t int_ms;

  /**
   * @brief The final delay in ms, 0 when the timer is cancelled.
   */
  uint32_t fin_ms;
} _bluecherry_tls_timer_t;

/**
 * @brief The mbedTLS state of the BlueCherry cloud connection.
 */
struct bluecherry_tls {
  /**
   * @brief The random number generator.
   */
  _bluecherry_tls_rng_t rng;

  /**
   * @brief The configuration holding certificates and settings.
   */
  mbedtls_ssl_config conf;

  /**
   * @brief The connection handle.
   */
  mbedtls_ssl_context ssl;

  /**
   * @brief True when ssl holds a (possibly half set up) session.
   */
  bool ssl_active;

  /**
   * @brief The DTLS retransmission timer of the session.
   */
  _bluecherry_tls_timer_t timer;

  /**
   * @brief The connected UDP socket of the session.
   */
  int sock;

  /**
   * @brief The server CA certificate chain.
   */
  mbedtls_x509_crt cacert;

  /**
   * @brief The device certificate.
   */
  mbedtls_x509_crt devcert;

  /**
   * @brief The device private key.
   */
  mbedtls_pk_context devkey;
};

#pragma region HELPERS

/**
 * @brief Seed a CTR-DRBG from the default entropy sources.
 *
 * @param rng The random number generator state to initialise.
 *
 * @return true on success, false otherwise. rng must be freed in both cases.
 */
static bool _bluecherry_tls_rng_init(_bluecherry_tls_rng_t* rng)
{
  static const char* pers = "bluecherry-lite";

  mbedtls_entropy_init(&rng->entropy);
  mbedtls_ctr_drbg_init(&rng->drbg);

#if defined(MBEDTLS_PSA_CRYPTO_C)
  /* Required with MBEDTLS_USE_PSA_CRYPTO or TLS 1.3 support compiled in, harmless otherwise. */
  psa_status_t status = psa_crypto_init();
  if(status != PSA_SUCCESS) {
    BC_LOGE("Could not initialise PSA crypto (%d)", (int)status);
    return false;
  }
#endif

  int ret = mbedtls_ctr_drbg_seed(&rng->drbg, mbedtls_entropy_func, &rng->entropy,
                                  (const unsigned char*)pers, strlen(pers));
  if(ret != 0) {
    BC_LOGE("Could not seed random number generator (-0x%04X)", (unsigned)-ret);
    return false;
  }

  return true;
}

/**
 * @brief Free a random number generator.
 *
 * @param rng The random number generator state to free.
 *
 * @return None.
 */
static void _bluecherry_tls_rng_free(_bluecherry_tls_rng_t* rng)
{
  mbedtls_ctr_drbg_free(&rng->drbg);
  mbedtls_entropy_free(&rng->entropy);
}

/**
 * @brief Get the current time in ms on the monotonic clock.
 *
 * @return The current time in ms.
 */
static int64_t _bluecherry_tls_now_ms(void)
{
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

/**
 * @brief Start or cancel the DTLS retransmission timer.
 *
 * @param ctx The timer state.
 * @param int_ms The intermediate delay in ms.
 * @param fin_ms The final delay in ms, 0 to cancel the timer.
 *
 * @return None.
 */
static void _bluecherry_tls_timer_set(void* ctx, uint32_t int_ms, uint32_t fin_ms)
{
  _bluecherry_tls_timer_t* timer = (_bluecherry_tls_timer_t*)ctx;
  timer->start_ms = _bluecherry_tls_now_ms();
  timer->int_ms = int_ms;
  timer->fin_ms = fin_ms;
}

/**
 * @brief Get the state of the DTLS retransmission timer.
 *
 * @param ctx The timer state.
 *
 * @return -1 if cancelled, 0 if no delay expired, 1 if the intermediate delay expired and 2 if
 * the final delay expired.
 */
static int _bluecherry_tls_timer_get(void* ctx)
{
  _bluecherry_tls_timer_t* timer = (_bluecherry_tls_timer_t*)ctx;
  if(timer->fin_ms == 0) {
    return -1;
  }

  int64_t elapsed = _bluecherry_tls_now_ms() - timer->start_ms;
  if(elapsed >= timer->fin_ms) {
    return 2;
  }
  if(elapsed >= timer->int_ms) {
    return 1;
  }
  return 0;
}

/**
 * @brief Send a datagram on the connected UDP socket.
 *
 * @param ctx The backend state.
 * @param buf The data to send.
 * @param len The length of the data.
 *
 * @return The number of bytes sent or an mbedTLS error code.
 */
static int _bluecherry_tls_net_send(void* ctx, const unsigned char* buf, size_t len)
{
  struct bluecherry_tls* tls = (struct bluecherry_tls*)ctx;

  ssize_t ret = send(tls->sock, buf, len, 0);
  if(ret < 0) {
    if(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    return MBEDTLS_ERR_NET_SEND_FAILED;
  }
  return (int)ret;
}

/**
 * @brief Receive a datagram from the connected UDP socket, waiting at most timeout ms.
 *
 * @param ctx The backend state.
 * @param buf The buffer to receive the data in.
 * @param len The size of the buffer.
 * @param timeout The maximum time to wait in ms, 0 to wait forever.
 *
 * @return The number of bytes received or an mbedTLS error code.
 */
static int _bluecherry_tls_net_recv_timeout(void* ctx, unsigned char* buf, size_t len,
                                            uint32_t timeout)
{
  struct bluecherry_tls* tls = (struct bluecherry_tls*)ctx;
  struct pollfd pfd = { .fd = tls->sock, .events = POLLIN };

  int ret = poll(&pfd, 1, timeout == 0 ? -1 : (int)timeout);
  if(ret == 0) {
    return MBEDTLS_ERR_SSL_TIMEOUT;
  }
  if(ret < 0) {
    return errno == EINTR ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_POLL_FAILED;
  }

  ssize_t n = recv(tls->sock, buf, len, 0);
  if(n < 0) {
    if(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return MBEDTLS_ERR_NET_RECV_FAILED;
  }
  return (int)n;
}

/**
 * @brief Write an EC private key as unencrypted PKCS#8 DER (RFC 5208 + RFC 5915).
 *
 * mbedTLS only writes EC keys in SEC1 format, OpenSSL writes PKCS#8. To keep the on-disk format
 * identical between both backends the PKCS#8 structure is built here, exactly like OpenSSL does:
 * the curve is stored in the algorithm identifier and omitted from the inner ECPrivateKey, which
 * does contain the public key.
 *
 * The DER data is written at the end of buf (mbedTLS ASN.1 writers work backwards).
 *
 * @param key The EC key pair.
 * @param buf The output buffer.
 * @param size The size of the output buffer.
 *
 * @return The length of the DER data or a negative mbedTLS error code.
 */
static int _bluecherry_tls_write_pkcs8_der(mbedtls_pk_context* key, unsigned char* buf, size_t size)
{
  int ret;
  size_t len = 0;
  size_t sub_len = 0;
  unsigned char* p = buf + size;
  unsigned char tmp[MBEDTLS_ECP_MAX_PT_LEN];
  size_t tmp_len = 0;
  const char* curve_oid = NULL;
  size_t curve_oid_len = 0;

  mbedtls_ecp_keypair* ec = mbedtls_pk_ec(*key);
  if(ec == NULL) {
    return MBEDTLS_ERR_PK_TYPE_MISMATCH;
  }

  ret = mbedtls_oid_get_oid_by_ec_grp(mbedtls_ecp_keypair_get_group_id(ec), &curve_oid,
                                      &curve_oid_len);
  if(ret != 0) {
    return ret;
  }

  /* ECPrivateKey.publicKey [1] BIT STRING */
  ret = mbedtls_ecp_write_public_key(ec, MBEDTLS_ECP_PF_UNCOMPRESSED, &tmp_len, tmp, sizeof(tmp));
  if(ret != 0) {
    return ret;
  }
  MBEDTLS_ASN1_CHK_ADD(sub_len, mbedtls_asn1_write_bitstring(&p, buf, tmp, tmp_len * 8));
  MBEDTLS_ASN1_CHK_ADD(sub_len, mbedtls_asn1_write_len(&p, buf, sub_len));
  MBEDTLS_ASN1_CHK_ADD(sub_len, mbedtls_asn1_write_tag(&p, buf,
                                                       MBEDTLS_ASN1_CONTEXT_SPECIFIC |
                                                           MBEDTLS_ASN1_CONSTRUCTED | 1));
  len += sub_len;

  /* ECPrivateKey.privateKey OCTET STRING */
  ret = mbedtls_ecp_write_key_ext(ec, &tmp_len, tmp, sizeof(tmp));
  if(ret == 0) {
    ret = mbedtls_asn1_write_octet_string(&p, buf, tmp, tmp_len);
  }
  mbedtls_platform_zeroize(tmp, sizeof(tmp));
  if(ret < 0) {
    return ret;
  }
  len += (size_t)ret;

  /* ECPrivateKey.version INTEGER 1 */
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_int(&p, buf, 1));
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&p, buf, len));
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&p, buf,
                                                   MBEDTLS_ASN1_CONSTRUCTED |
                                                       MBEDTLS_ASN1_SEQUENCE));

  /* PrivateKeyInfo.privateKey OCTET STRING { ECPrivateKey } */
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&p, buf, len));
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_OCTET_STRING));

  /* PrivateKeyInfo.privateKeyAlgorithm { id-ecPublicKey, namedCurve } */
  sub_len = 0;
  MBEDTLS_ASN1_CHK_ADD(sub_len, mbedtls_asn1_write_oid(&p, buf, curve_oid, curve_oid_len));
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_algorithm_identifier(
                                &p, buf, MBEDTLS_OID_EC_ALG_UNRESTRICTED,
                                MBEDTLS_OID_SIZE(MBEDTLS_OID_EC_ALG_UNRESTRICTED), sub_len));

  /* PrivateKeyInfo.version INTEGER 0 */
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_int(&p, buf, 0));
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_len(&p, buf, len));
  MBEDTLS_ASN1_CHK_ADD(len, mbedtls_asn1_write_tag(&p, buf,
                                                   MBEDTLS_ASN1_CONSTRUCTED |
                                                       MBEDTLS_ASN1_SEQUENCE));

  return (int)len;
}

/**
 * @brief Copy a value into an mbedTLS subject name string, escaping special characters.
 *
 * mbedtls_x509_string_to_names() parses RFC 4514 strings, so characters with a special meaning
 * are escaped to put the value in the CSR verbatim, like OpenSSL does.
 *
 * @param out The output buffer.
 * @param size The size of the output buffer.
 * @param value The value to escape.
 *
 * @return true on success, false when the output buffer is too small.
 */
static bool _bluecherry_tls_escape_name(char* out, size_t size, const char* value)
{
  size_t pos = 0;
  for(const char* c = value; *c != '\0'; ++c) {
    if(strchr(",=+<>#;\\\"", *c) != NULL) {
      if(pos + 1 >= size) {
        return false;
      }
      out[pos++] = '\\';
    }
    if(pos + 1 >= size) {
      return false;
    }
    out[pos++] = *c;
  }
  out[pos] = '\0';
  return true;
}

#pragma endregion
#pragma region BACKEND

struct bluecherry_tls* _bluecherry_tls_new(void)
{
  struct bluecherry_tls* tls = calloc(1, sizeof(struct bluecherry_tls));
  if(!tls) {
    BC_LOGE("Could not allocate SSL state");
    return NULL;
  }

  tls->sock = -1;
  mbedtls_ssl_config_init(&tls->conf);
  mbedtls_x509_crt_init(&tls->cacert);
  mbedtls_x509_crt_init(&tls->devcert);
  mbedtls_pk_init(&tls->devkey);

  if(!_bluecherry_tls_rng_init(&tls->rng)) {
    _bluecherry_tls_free(tls);
    return NULL;
  }

  int ret = mbedtls_ssl_config_defaults(&tls->conf, MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                        MBEDTLS_SSL_PRESET_DEFAULT);
  if(ret != 0) {
    BC_LOGE("Could not create SSL context (-0x%04X)", (unsigned)-ret);
    _bluecherry_tls_free(tls);
    return NULL;
  }

  mbedtls_ssl_conf_authmode(&tls->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
  mbedtls_ssl_conf_rng(&tls->conf, mbedtls_ctr_drbg_random, &tls->rng.drbg);
  /* BlueCherry server does not include the RFC 5746 renegotiation_info extension.
   * Allow connecting to it, renegotiation itself is never used. */
  mbedtls_ssl_conf_legacy_renegotiation(&tls->conf, MBEDTLS_SSL_LEGACY_NO_RENEGOTIATION);
  /* Short operational read timeout used by CoAP RXTX, the handshake uses the DTLS
   * retransmission timer instead. */
  mbedtls_ssl_conf_read_timeout(&tls->conf, BLUECHERRY_SSL_READ_TIMEOUT);
  return tls;
}

void _bluecherry_tls_free(struct bluecherry_tls* tls)
{
  if(!tls) {
    return;
  }
  _bluecherry_tls_close(tls);
  mbedtls_ssl_config_free(&tls->conf);
  mbedtls_x509_crt_free(&tls->cacert);
  mbedtls_x509_crt_free(&tls->devcert);
  mbedtls_pk_free(&tls->devkey);
  _bluecherry_tls_rng_free(&tls->rng);
  free(tls);
}

bool _bluecherry_tls_configure_credentials(struct bluecherry_tls* tls, const char* caCert,
                                           const char* devCert, const char* devKey)
{
  /* PEM input must be passed to mbedTLS including the 0-terminator. */
  int ret = mbedtls_x509_crt_parse(&tls->cacert, (const unsigned char*)caCert,
                                   strlen(caCert) + 1);
  if(ret < 0 || tls->cacert.raw.p == NULL) {
    BC_LOGE("Could not parse CA certificate chain (-0x%04X)", (unsigned)-ret);
    return false;
  }
  mbedtls_ssl_conf_ca_chain(&tls->conf, &tls->cacert, NULL);

  if(devCert && devKey) {
    ret = mbedtls_x509_crt_parse(&tls->devcert, (const unsigned char*)devCert,
                                 strlen(devCert) + 1);
    if(ret != 0) {
      BC_LOGE("Could not parse device certificate (-0x%04X)", (unsigned)-ret);
      return false;
    }

    /* Accepts both PKCS#8 ("PRIVATE KEY") and SEC1 ("EC PRIVATE KEY") PEM keys. */
    ret = mbedtls_pk_parse_key(&tls->devkey, (const unsigned char*)devKey, strlen(devKey) + 1,
                               NULL, 0, mbedtls_ctr_drbg_random, &tls->rng.drbg);
    if(ret != 0) {
      BC_LOGE("Could not parse device private key (-0x%04X)", (unsigned)-ret);
      return false;
    }

    if(mbedtls_pk_check_pair(&tls->devcert.pk, &tls->devkey, mbedtls_ctr_drbg_random,
                             &tls->rng.drbg) != 0) {
      BC_LOGE("Device private key does not match certificate");
      return false;
    }

    ret = mbedtls_ssl_conf_own_cert(&tls->conf, &tls->devcert, &tls->devkey);
    if(ret != 0) {
      BC_LOGE("Could not load device certificate into SSL context (-0x%04X)", (unsigned)-ret);
      return false;
    }
  }

  return true;
}

bool _bluecherry_tls_connect(struct bluecherry_tls* tls, int sock, const struct sockaddr* addr,
                             const char* host)
{
  (void)addr;
  int ret;

  _bluecherry_tls_close(tls);

  mbedtls_ssl_init(&tls->ssl);
  tls->ssl_active = true;
  tls->sock = sock;

  ret = mbedtls_ssl_setup(&tls->ssl, &tls->conf);
  if(ret != 0) {
    BC_LOGE("Could not create SSL object (-0x%04X)", (unsigned)-ret);
    return false;
  }

  /* Sets the SNI extension and the name the server certificate is verified against. */
  ret = mbedtls_ssl_set_hostname(&tls->ssl, host);
  if(ret != 0) {
    BC_LOGE("Could not set SSL hostname (-0x%04X)", (unsigned)-ret);
    return false;
  }

  mbedtls_ssl_set_bio(&tls->ssl, tls, _bluecherry_tls_net_send, NULL,
                      _bluecherry_tls_net_recv_timeout);
  mbedtls_ssl_set_timer_cb(&tls->ssl, &tls->timer, _bluecherry_tls_timer_set,
                           _bluecherry_tls_timer_get);

  /* The DTLS retransmission timer (1 s doubling up to 60 s) drives retransmits during the
   * handshake, every retransmit returns control to this loop. */
  time_t start = time(NULL);
  while((ret = mbedtls_ssl_handshake(&tls->ssl)) != 0) {
    if(ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      if(difftime(time(NULL), start) >= SSL_HANDSHAKE_TIMEOUT_SEC) {
        BC_LOGE("DTLS handshake timeout");
        return false;
      }
      continue;
    }
    if(ret == MBEDTLS_ERR_SSL_TIMEOUT) {
      BC_LOGE("DTLS handshake timeout");
      return false;
    }

    BC_LOGE("DTLS handshake failed (mbedTLS error -0x%04X)", (unsigned)-ret);
#ifdef BC_LOG_ENABLE
    {
      uint32_t flags = mbedtls_ssl_get_verify_result(&tls->ssl);
      if(flags != 0 && flags != (uint32_t)-1) {
        char verify_buf[256];
        int len = mbedtls_x509_crt_verify_info(verify_buf, sizeof(verify_buf), "  ", flags);
        if(len > 0 && verify_buf[len - 1] == '\n') {
          verify_buf[len - 1] = '\0';
        }
        BC_LOGE("  Server certificate verification failed:\n%s", verify_buf);
      }
    }
#endif
    return false;
  }

  return true;
}

void _bluecherry_tls_close(struct bluecherry_tls* tls)
{
  if(tls && tls->ssl_active) {
    mbedtls_ssl_free(&tls->ssl);
    tls->ssl_active = false;
    tls->sock = -1;
  }
}

int _bluecherry_tls_read(struct bluecherry_tls* tls, unsigned char* buf, size_t len)
{
  int ret = mbedtls_ssl_read(&tls->ssl, buf, len);
  if(ret > 0) {
    return ret;
  }

  if(ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE ||
     ret == MBEDTLS_ERR_SSL_TIMEOUT) {
    return 0;
  }

  BC_LOGE("mbedtls_ssl_read failed (mbedTLS error -0x%04X)", (unsigned)-ret);
  return -1;
}

int _bluecherry_tls_write(struct bluecherry_tls* tls, const unsigned char* buf, size_t len)
{
  while(true) {
    int ret = mbedtls_ssl_write(&tls->ssl, buf, len);
    if(ret > 0) {
      return ret;
    }

    if(ret == MBEDTLS_ERR_SSL_WANT_READ || ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      continue;
    }

    BC_LOGE("mbedtls_ssl_write failed (mbedTLS error -0x%04X)", (unsigned)-ret);
    return -1;
  }
}

bool _bluecherry_tls_gen_key_and_csr(const char* commonName, char* pkeyPem, size_t pkeyPemSize,
                                     unsigned char* csrDer, size_t csrDerSize, size_t* csrDerLen)
{
  bool success = false;
  int ret;
  _bluecherry_tls_rng_t rng;
  mbedtls_pk_context pkey;
  mbedtls_x509write_csr req;
  unsigned char der[BC_DER_BUF_SIZE];
  char cn[2 * BLUECHERRY_ZTP_SUBJ_BUF_SIZE];
  char subject[2 * BLUECHERRY_ZTP_SUBJ_BUF_SIZE + 16];

  mbedtls_pk_init(&pkey);
  mbedtls_x509write_csr_init(&req);

  if(!_bluecherry_tls_rng_init(&rng)) {
    goto cleanup;
  }

  ret = mbedtls_pk_setup(&pkey, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
  if(ret == 0) {
    ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(pkey),
                              mbedtls_ctr_drbg_random, &rng.drbg);
  }
  if(ret != 0) {
    BC_LOGE("Failed to generate EC P-256 key pair (-0x%04X)", (unsigned)-ret);
    goto cleanup;
  }

  {
    int der_len = _bluecherry_tls_write_pkcs8_der(&pkey, der, sizeof(der));
    if(der_len < 0) {
      BC_LOGE("Failed to encode private key (-0x%04X)", (unsigned)-der_len);
      goto cleanup;
    }

    size_t olen = 0;
    ret = mbedtls_pem_write_buffer(BC_PEM_PKCS8_BEGIN, BC_PEM_PKCS8_END,
                                   der + sizeof(der) - der_len, (size_t)der_len,
                                   (unsigned char*)pkeyPem, pkeyPemSize, &olen);
    mbedtls_platform_zeroize(der, sizeof(der));
    if(ret != 0) {
      goto cleanup;
    }
  }

  if(!_bluecherry_tls_escape_name(cn, sizeof(cn), commonName)) {
    goto cleanup;
  }
  snprintf(subject, sizeof(subject), "C=BE,CN=%s", cn);

  mbedtls_x509write_csr_set_md_alg(&req, MBEDTLS_MD_SHA256);
  mbedtls_x509write_csr_set_key(&req, &pkey);
  if(mbedtls_x509write_csr_set_subject_name(&req, subject) != 0) {
    goto cleanup;
  }

  ret = mbedtls_x509write_csr_der(&req, der, sizeof(der), mbedtls_ctr_drbg_random, &rng.drbg);
  if(ret < 0) {
    BC_LOGE("Failed to sign CSR (-0x%04X)", (unsigned)-ret);
    goto cleanup;
  }
  if(ret == 0 || (size_t)ret > csrDerSize) {
    BC_LOGE("Failed to encode CSR to DER");
    goto cleanup;
  }

  /* The DER data is written at the end of the buffer. */
  *csrDerLen = (size_t)ret;
  memcpy(csrDer, der + sizeof(der) - ret, (size_t)ret);

  success = true;

cleanup:
  if(!success) {
    pkeyPem[0] = '\0';
  }
  mbedtls_x509write_csr_free(&req);
  mbedtls_pk_free(&pkey);
  _bluecherry_tls_rng_free(&rng);
  return success;
}

bool _bluecherry_tls_der_cert_to_pem(const unsigned char* der, size_t derLen, char* pem,
                                     size_t pemSize)
{
  bool success = false;
  mbedtls_x509_crt cert;
  mbedtls_x509_crt_init(&cert);

  int ret = mbedtls_x509_crt_parse_der(&cert, der, derLen);
  if(ret != 0) {
    BC_LOGE("Failed to parse DER certificate (-0x%04X)", (unsigned)-ret);
    goto cleanup;
  }

  size_t olen = 0;
  ret = mbedtls_pem_write_buffer(BC_PEM_CERT_BEGIN, BC_PEM_CERT_END, cert.raw.p, cert.raw.len,
                                 (unsigned char*)pem, pemSize, &olen);
  if(ret == MBEDTLS_ERR_BASE64_BUFFER_TOO_SMALL) {
    BC_LOGE("PEM certificate too large for buffer");
    goto cleanup;
  }
  if(ret != 0) {
    BC_LOGE("Failed to convert certificate to PEM (-0x%04X)", (unsigned)-ret);
    goto cleanup;
  }

  success = true;

cleanup:
  mbedtls_x509_crt_free(&cert);
  return success;
}

#pragma endregion
