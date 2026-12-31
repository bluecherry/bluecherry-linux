/**
 * @file bclite_tls_openssl.c
 * @author Daan Pape <daan@dptechnics.com>
 * @brief OpenSSL implementation of the BlueCherry lite DTLS and crypto backend.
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
 */

#include "bclite_tls.h"

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/bio.h>
#include <openssl/err.h>

/**
 * @brief The OpenSSL state of the BlueCherry cloud connection.
 */
struct bluecherry_tls {
  /**
   * @brief The OpenSSL connection handle.
   */
  SSL* ssl;

  /**
   * @brief The OpenSSL context holding certificates and configuration.
   */
  SSL_CTX* ssl_ctx;

  /**
   * @brief The device certificate.
   */
  X509* devcert;

  /**
   * @brief The device private key.
   */
  EVP_PKEY* devkey;
};

/**
 * @brief Initialise the OpenSSL context for DTLS client operation.
 *
 * Creates an SSL_CTX with DTLS_client_method() and enables peer certificate verification. OpenSSL
 * seeds its RNG from the OS (/dev/urandom) automatically, so no explicit seeding is needed.
 *
 * @return The new context or NULL on failure.
 */
struct bluecherry_tls* _bluecherry_tls_new(void)
{
  struct bluecherry_tls* tls = calloc(1, sizeof(struct bluecherry_tls));
  if(!tls) {
    BC_LOGE("Could not allocate SSL state");
    return NULL;
  }

  tls->ssl_ctx = SSL_CTX_new(DTLS_client_method());
  if(!tls->ssl_ctx) {
    BC_LOGE("Could not create SSL context");
    free(tls);
    return NULL;
  }

  SSL_CTX_set_verify(tls->ssl_ctx, SSL_VERIFY_PEER, NULL);
  /* BlueCherry server does not include the RFC 5746 renegotiation_info extension.
   * Allow connecting to it without blocking on "unsafe legacy renegotiation". */
  SSL_CTX_set_options(tls->ssl_ctx, SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION);
  return tls;
}

/**
 * @brief Cleanup all OpenSSL resources.
 *
 * Frees the SSL session, SSL context, and all loaded certificate and key objects.
 *
 * @return None.
 */
void _bluecherry_tls_free(struct bluecherry_tls* tls)
{
  if(!tls) {
    return;
  }
  if(tls->ssl) {
    SSL_free(tls->ssl);
  }
  if(tls->ssl_ctx) {
    SSL_CTX_free(tls->ssl_ctx);
  }
  if(tls->devcert) {
    X509_free(tls->devcert);
  }
  if(tls->devkey) {
    EVP_PKEY_free(tls->devkey);
  }
  free(tls);
}

bool _bluecherry_tls_configure_credentials(struct bluecherry_tls* tls, const char* caCert,
                                           const char* devCert, const char* devKey)
{
  BIO* bio = BIO_new_mem_buf(caCert, -1);
  if(!bio) {
    BC_LOGE("Could not create BIO for CA certificate");
    return false;
  }

  X509_STORE* store = SSL_CTX_get_cert_store(tls->ssl_ctx);
  bool loaded = false;
  X509* cert;
  while((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
    X509_STORE_add_cert(store, cert);
    X509_free(cert);
    loaded = true;
  }
  BIO_free(bio);

  if(!loaded) {
    BC_LOGE("Could not parse CA certificate chain");
    return false;
  }

  if(devCert && devKey) {
    bio = BIO_new_mem_buf(devCert, -1);
    if(!bio) {
      BC_LOGE("Could not create BIO for device certificate");
      return false;
    }
    tls->devcert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if(!tls->devcert) {
      BC_LOGE("Could not parse device certificate");
      return false;
    }

    bio = BIO_new_mem_buf(devKey, -1);
    if(!bio) {
      BC_LOGE("Could not create BIO for device private key");
      return false;
    }
    tls->devkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if(!tls->devkey) {
      BC_LOGE("Could not parse device private key");
      return false;
    }

    if(SSL_CTX_use_certificate(tls->ssl_ctx, tls->devcert) != 1) {
      BC_LOGE("Could not load device certificate into SSL context");
      return false;
    }
    if(SSL_CTX_use_PrivateKey(tls->ssl_ctx, tls->devkey) != 1) {
      BC_LOGE("Could not load device private key into SSL context");
      return false;
    }
    if(SSL_CTX_check_private_key(tls->ssl_ctx) != 1) {
      BC_LOGE("Device private key does not match certificate");
      return false;
    }
  }

  return true;
}

/**
 * @brief Wrap the connected UDP socket in an OpenSSL DTLS BIO and perform the handshake.
 *
 * Drives the handshake loop with DTLS retransmit support. The operational read timeout is set
 * after the handshake completes.
 */
bool _bluecherry_tls_connect(struct bluecherry_tls* tls, int sock, const struct sockaddr* addr,
                             const char* host)
{
  int ret;

  _bluecherry_tls_close(tls);

  tls->ssl = SSL_new(tls->ssl_ctx);
  if(!tls->ssl) {
    BC_LOGE("Could not create SSL object");
    return false;
  }

  {
    BIO* bio = BIO_new_dgram(sock, BIO_NOCLOSE);
    if(!bio) {
      BC_LOGE("Could not create DTLS BIO");
      return false;
    }
    BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_CONNECTED, 0, (void*)addr);
    SSL_set_bio(tls->ssl, bio, bio);
  }

  SSL_set_tlsext_host_name(tls->ssl, host);
  SSL_set1_host(tls->ssl, host);

  {
    /* Short per-recv timeout drives DTLS retransmit during the handshake. */
    struct timeval hs_tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &hs_tv, sizeof(hs_tv));

    time_t start = time(NULL);
    while(true) {
      ret = SSL_connect(tls->ssl);
      if(ret == 1) {
        break;
      }

      int err = SSL_get_error(tls->ssl, ret);
      if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
         (err == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK))) {
        if(difftime(time(NULL), start) >= SSL_HANDSHAKE_TIMEOUT_SEC) {
          BC_LOGE("DTLS handshake timeout");
          return false;
        }
        DTLSv1_handle_timeout(tls->ssl);
        continue;
      }
      BC_LOGE("DTLS handshake failed (SSL error %d)", err);
#ifdef BC_LOG_ENABLE
      {
        unsigned long ssl_err;
        char ssl_err_buf[256];
        while((ssl_err = ERR_get_error()) != 0) {
          ERR_error_string_n(ssl_err, ssl_err_buf, sizeof(ssl_err_buf));
          BC_LOGE("  %s", ssl_err_buf);
        }
      }
#endif
      return false;
    }
  }

  {
    /* Switch to the short operational read timeout used by CoAP RXTX. */
    struct timeval op_tv = { .tv_sec = 0,
                             .tv_usec = (suseconds_t)BLUECHERRY_SSL_READ_TIMEOUT * 1000 };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &op_tv, sizeof(op_tv));
  }

  return true;
}

void _bluecherry_tls_close(struct bluecherry_tls* tls)
{
  if(tls && tls->ssl) {
    SSL_free(tls->ssl);
    tls->ssl = NULL;
  }
}

int _bluecherry_tls_read(struct bluecherry_tls* tls, unsigned char* buf, size_t len)
{
  int ret = SSL_read(tls->ssl, buf, (int)len);
  if(ret > 0) {
    return ret;
  }

  int err = SSL_get_error(tls->ssl, ret);
  if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ||
     (err == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
    DTLSv1_handle_timeout(tls->ssl);
    return 0;
  }

  BC_LOGE("SSL_read failed (SSL error %d)", err);
  return -1;
}

int _bluecherry_tls_write(struct bluecherry_tls* tls, const unsigned char* buf, size_t len)
{
  while(true) {
    int ret = SSL_write(tls->ssl, buf, (int)len);
    if(ret > 0) {
      return ret;
    }

    int err = SSL_get_error(tls->ssl, ret);
    if(err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
      continue;
    }

    BC_LOGE("SSL_write failed (SSL error %d)", err);
    return -1;
  }
}

bool _bluecherry_tls_gen_key_and_csr(const char* commonName, char* pkeyPem, size_t pkeyPemSize,
                                     unsigned char* csrDer, size_t csrDerSize, size_t* csrDerLen)
{
  bool success = false;
  EVP_PKEY* pkey = NULL;
  X509_REQ* req = NULL;

  pkey = EVP_EC_gen("P-256");
  if(!pkey) {
    BC_LOGE("Failed to generate EC P-256 key pair");
    goto cleanup;
  }

  {
    BIO* bio = BIO_new(BIO_s_mem());
    if(!bio) {
      goto cleanup;
    }

    int ok = PEM_write_bio_PrivateKey(bio, pkey, NULL, NULL, 0, NULL, NULL);
    BUF_MEM* bptr = NULL;
    BIO_get_mem_ptr(bio, &bptr);

    if(!ok || !bptr || bptr->length >= pkeyPemSize) {
      BIO_free(bio);
      goto cleanup;
    }
    memcpy(pkeyPem, bptr->data, bptr->length);
    pkeyPem[bptr->length] = '\0';
    BIO_free(bio);
  }

  req = X509_REQ_new();
  if(!req) {
    goto cleanup;
  }

  X509_NAME* name = X509_REQ_get_subject_name(req);
  if(X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC, (const unsigned char*)"BE", -1, -1, 0) !=
         1 ||
     X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char*)commonName, -1,
                                -1, 0) != 1) {
    goto cleanup;
  }

  if(X509_REQ_set_pubkey(req, pkey) != 1) {
    goto cleanup;
  }

  if(X509_REQ_sign(req, pkey, EVP_sha256()) <= 0) {
    BC_LOGE("Failed to sign CSR");
    goto cleanup;
  }

  {
    unsigned char* der = NULL;
    int der_len = i2d_X509_REQ(req, &der);
    if(der_len <= 0 || der_len > (int)csrDerSize) {
      if(der) {
        OPENSSL_free(der);
      }
      BC_LOGE("Failed to encode CSR to DER");
      goto cleanup;
    }
    *csrDerLen = (size_t)der_len;
    memcpy(csrDer, der, (size_t)der_len);
    OPENSSL_free(der);
  }

  success = true;

cleanup:
  if(pkey) {
    EVP_PKEY_free(pkey);
  }
  if(req) {
    X509_REQ_free(req);
  }
  return success;
}

bool _bluecherry_tls_der_cert_to_pem(const unsigned char* der, size_t derLen, char* pem,
                                     size_t pemSize)
{
  const unsigned char* p = der;
  X509* cert = d2i_X509(NULL, &p, (long)derLen);
  if(!cert) {
    BC_LOGE("Failed to parse DER certificate");
    return false;
  }

  BIO* bio = BIO_new(BIO_s_mem());
  if(!bio || PEM_write_bio_X509(bio, cert) != 1) {
    BIO_free(bio);
    X509_free(cert);
    BC_LOGE("Failed to convert certificate to PEM");
    return false;
  }

  BUF_MEM* bptr = NULL;
  BIO_get_mem_ptr(bio, &bptr);
  if(!bptr || bptr->length >= pemSize) {
    BIO_free(bio);
    X509_free(cert);
    BC_LOGE("PEM certificate too large for buffer");
    return false;
  }

  memcpy(pem, bptr->data, bptr->length);
  pem[bptr->length] = '\0';

  BIO_free(bio);
  X509_free(cert);
  return true;
}
