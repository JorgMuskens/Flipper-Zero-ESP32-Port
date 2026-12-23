/* AES-256-CBC behind the furi_hal_crypto session API.
 *
 * As on the STM32 target, a key is loaded together with an IV, consecutive
 * encrypt/decrypt calls continue the CBC chain, and unload ends the session.
 *
 * Differences with a real Flipper: the enclave slot keys are derived from this
 * chip, so files encrypted on another device (including the factory encrypted
 * Sub-GHz keystores) cannot be read here. */
#include "furi_hal_crypto.h"
#include "furi_hal_crypto_i.h"

#include <string.h>

#include <furi.h>
#include <mbedtls/aes.h>
#include <mbedtls/platform_util.h>

#define TAG "FuriHalCrypto"

#define AES_KEY_BITS   256
#define AES_KEY_SIZE   32
#define AES_BLOCK_SIZE 16
#define LOCK_TIMEOUT_MS 1000

#define ENCLAVE_LABEL "FlipperESP32-enclave-slot-v1"

static FuriMutex* s_mutex;
static FuriThreadId s_owner;
static mbedtls_aes_context s_encrypt;
static mbedtls_aes_context s_decrypt;
static uint8_t s_iv[AES_BLOCK_SIZE];

void furi_hal_crypto_aes_init(void) {
    if(!s_mutex) s_mutex = furi_mutex_alloc(FuriMutexTypeNormal);
}

static bool session_is_mine(void) {
    return s_owner && s_owner == furi_thread_get_current_id();
}

static void session_end(void) {
    mbedtls_aes_free(&s_encrypt);
    mbedtls_aes_free(&s_decrypt);
    mbedtls_platform_zeroize(s_iv, sizeof(s_iv));
    s_owner = NULL;
    furi_check(furi_mutex_release(s_mutex) == FuriStatusOk);
}

bool furi_hal_crypto_load_key(const uint8_t* key, const uint8_t* iv) {
    if(!key || !iv || !s_mutex) return false;

    /* Some apps load a new key without unloading the previous one. */
    if(!session_is_mine()) {
        if(furi_mutex_acquire(s_mutex, furi_ms_to_ticks(LOCK_TIMEOUT_MS)) != FuriStatusOk) {
            FURI_LOG_E(TAG, "AES engine is in use");
            return false;
        }
        s_owner = furi_thread_get_current_id();
        mbedtls_aes_init(&s_encrypt);
        mbedtls_aes_init(&s_decrypt);
    }

    if(mbedtls_aes_setkey_enc(&s_encrypt, key, AES_KEY_BITS) != 0 ||
       mbedtls_aes_setkey_dec(&s_decrypt, key, AES_KEY_BITS) != 0) {
        session_end();
        return false;
    }
    memcpy(s_iv, iv, sizeof(s_iv));
    return true;
}

bool furi_hal_crypto_unload_key(void) {
    if(!session_is_mine()) return false;
    session_end();
    return true;
}

bool furi_hal_crypto_enclave_load_key(uint8_t slot, const uint8_t* iv) {
    if(slot == 0 || slot > FURI_HAL_CRYPTO_ENCLAVE_UNIQUE_KEY_SLOT || !iv) return false;

    uint8_t label[sizeof(ENCLAVE_LABEL)];
    memcpy(label, ENCLAVE_LABEL, sizeof(label));
    label[sizeof(label) - 1] = slot;

    uint8_t key[AES_KEY_SIZE];
    bool ok = furi_hal_crypto_derive_device_key(label, sizeof(label), key) &&
              furi_hal_crypto_load_key(key, iv);
    mbedtls_platform_zeroize(key, sizeof(key));
    return ok;
}

bool furi_hal_crypto_enclave_unload_key(uint8_t slot) {
    UNUSED(slot);
    return furi_hal_crypto_unload_key();
}

static bool crypt(int mode, const uint8_t* input, uint8_t* output, size_t size) {
    if(!input || !output || size == 0 || (size % AES_BLOCK_SIZE) != 0) return false;
    if(!session_is_mine()) return false;
    mbedtls_aes_context* context = mode == MBEDTLS_AES_ENCRYPT ? &s_encrypt : &s_decrypt;
    return mbedtls_aes_crypt_cbc(context, mode, size, s_iv, input, output) == 0;
}

bool furi_hal_crypto_encrypt(const uint8_t* input, uint8_t* output, size_t size) {
    return crypt(MBEDTLS_AES_ENCRYPT, input, output, size);
}

bool furi_hal_crypto_decrypt(const uint8_t* input, uint8_t* output, size_t size) {
    return crypt(MBEDTLS_AES_DECRYPT, input, output, size);
}
