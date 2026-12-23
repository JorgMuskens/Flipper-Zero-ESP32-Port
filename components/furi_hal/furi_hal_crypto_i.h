#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/** Derive a 256 bit key that is unique to this chip.
 *
 * HMAC-SHA256(eFuse unique ID || base MAC, label). The result survives
 * reflashing. It protects data on a removed SD card, not against someone who
 * holds the device (that needs ESP32 flash encryption and secure boot). */
bool furi_hal_crypto_derive_device_key(const void* label, size_t label_size, uint8_t key[32]);

/** Allocate the AES session state. Called from furi_hal_crypto_init(). */
void furi_hal_crypto_aes_init(void);
