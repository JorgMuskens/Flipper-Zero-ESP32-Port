/* Crypto Self-test — runs the secure-enclave AES-256-CBC encrypt/decrypt
 * round trip without needing a working interactive USB CLI. Writes a plain
 * text report to the SD card at /ext/crypto_selftest.txt and shows a short
 * PASS/FAIL summary on screen. Press Back to exit. */

#include <furi.h>
#include <furi_hal.h>
#include <furi_hal_crypto.h>

#include <gui/gui.h>
#include <gui/view_port.h>
#include <input/input.h>
#include <storage/storage.h>

#include <stdio.h>
#include <string.h>

#define TAG           "CryptoSelftest"
#define TEST_KEY_SLOT 5
#define REPORT_PATH   EXT_PATH("crypto_selftest.txt")

typedef struct {
    FuriMessageQueue* input_queue;
    bool pass;
    bool wrote_file;
    char summary_line1[48];
    char summary_line2[48];
} CryptoSelftestApp;

static void hex_encode(const uint8_t* data, size_t size, char* out, size_t out_size) {
    size_t needed = size * 2 + 1;
    if(out_size < needed) size = (out_size - 1) / 2;
    for(size_t i = 0; i < size; i++) {
        snprintf(out + i * 2, 3, "%02x", data[i]);
    }
}

/* Runs the AES-256-CBC round trip through the same enclave key-slot API the
 * `crypto` CLI command uses, and writes a human-readable report to the SD
 * card. Returns true if the decrypted text matches the original plaintext. */
static bool crypto_selftest_run(Storage* storage, char* line1, char* line2) {
    const uint8_t iv[16] = {0};
    const char* plaintext = "Flipper crypto self-test OK";
    size_t text_len = strlen(plaintext);

    /* Pad to a 16-byte block boundary, like the `crypto` CLI command does. */
    size_t size = text_len + 1;
    size_t remain = size % 16;
    if(remain) size = size - remain + 16;

    uint8_t* plain_buf = calloc(1, size);
    uint8_t* cipher_buf = calloc(1, size);
    uint8_t* decrypted_buf = calloc(1, size);
    memcpy(plain_buf, plaintext, text_len);

    bool encrypt_ok = false;
    bool decrypt_ok = false;

    if(furi_hal_crypto_enclave_load_key(TEST_KEY_SLOT, iv)) {
        encrypt_ok = furi_hal_crypto_encrypt(plain_buf, cipher_buf, size);
        furi_hal_crypto_enclave_unload_key(TEST_KEY_SLOT);
    }

    if(encrypt_ok && furi_hal_crypto_enclave_load_key(TEST_KEY_SLOT, iv)) {
        decrypt_ok = furi_hal_crypto_decrypt(cipher_buf, decrypted_buf, size);
        furi_hal_crypto_enclave_unload_key(TEST_KEY_SLOT);
    }

    bool matches = decrypt_ok && memcmp(plain_buf, decrypted_buf, text_len) == 0;
    /* A pass-through "encrypt" that just copies the data would still make
     * decrypted_buf match plaintext, so also require the ciphertext to
     * actually differ from the plaintext — that catches a stubbed-out
     * encrypt/decrypt pair as a FAIL instead of a false PASS. */
    bool ciphertext_changed = encrypt_ok && memcmp(plain_buf, cipher_buf, size) != 0;
    bool pass = matches && ciphertext_changed;

    char cipher_hex[size * 2 + 1];
    hex_encode(cipher_buf, size, cipher_hex, sizeof(cipher_hex));

    snprintf(line1, 48, "Slot %d: %s", TEST_KEY_SLOT, pass ? "PASS" : "FAIL");
    snprintf(
        line2,
        48,
        "%s",
        !encrypt_ok    ? "encrypt() failed" :
        !decrypt_ok    ? "decrypt() failed" :
        !ciphertext_changed ? "ciphertext == plaintext!" :
        !matches       ? "decrypted text mismatch" :
                         "round trip OK");

    File* file = storage_file_alloc(storage);
    bool wrote = false;
    if(storage_file_open(file, REPORT_PATH, FSAM_WRITE, FSOM_CREATE_ALWAYS)) {
        FuriString* report = furi_string_alloc();
        furi_string_cat_printf(report, "Flipper ESP32 crypto self-test\r\n");
        furi_string_cat_printf(report, "Firmware: %s\r\n", furi_hal_version_get_name_ptr());
        furi_string_cat_printf(report, "Key slot: %d\r\n", TEST_KEY_SLOT);
        furi_string_cat_printf(report, "Plaintext: \"%s\"\r\n", plaintext);
        furi_string_cat_printf(report, "Ciphertext (hex): %s\r\n", cipher_hex);
        furi_string_cat_printf(
            report, "Decrypted: \"%.*s\"\r\n", (int)text_len, (const char*)decrypted_buf);
        furi_string_cat_printf(report, "encrypt() returned: %s\r\n", encrypt_ok ? "true" : "false");
        furi_string_cat_printf(report, "decrypt() returned: %s\r\n", decrypt_ok ? "true" : "false");
        furi_string_cat_printf(
            report, "Ciphertext differs from plaintext: %s\r\n", ciphertext_changed ? "yes" : "no");
        furi_string_cat_printf(
            report, "Decrypted text matches original: %s\r\n", matches ? "yes" : "no");
        furi_string_cat_printf(report, "\r\nResult: %s\r\n", pass ? "PASS" : "FAIL");

        wrote = storage_file_write(
                    file, furi_string_get_cstr(report), furi_string_size(report)) ==
                furi_string_size(report);
        storage_file_close(file);
        furi_string_free(report);
    } else {
        FURI_LOG_E(TAG, "Could not open %s for writing", REPORT_PATH);
    }
    storage_file_free(file);

    free(plain_buf);
    free(cipher_buf);
    free(decrypted_buf);

    if(!wrote) {
        snprintf(line2, 48, "Could not write to SD card");
    }

    return pass && wrote;
}

static void crypto_selftest_draw_callback(Canvas* canvas, void* ctx) {
    CryptoSelftestApp* app = ctx;
    canvas_clear(canvas);
    canvas_set_font(canvas, FontPrimary);
    canvas_draw_str(canvas, 2, 12, "Crypto Self-test");
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str(canvas, 2, 26, app->summary_line1);
    canvas_draw_str(canvas, 2, 38, app->summary_line2);
    if(app->wrote_file) {
        canvas_draw_str(canvas, 2, 52, "See /ext/crypto_selftest.txt");
    }
    canvas_draw_str(canvas, 2, 63, "Press Back to exit");
}

static void crypto_selftest_input_callback(InputEvent* input_event, void* ctx) {
    CryptoSelftestApp* app = ctx;
    furi_message_queue_put(app->input_queue, input_event, FuriWaitForever);
}

int32_t crypto_selftest_app(void* p) {
    UNUSED(p);

    CryptoSelftestApp* app = malloc(sizeof(CryptoSelftestApp));
    app->input_queue = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->pass = false;
    app->wrote_file = false;
    snprintf(app->summary_line1, sizeof(app->summary_line1), "Running...");
    app->summary_line2[0] = '\0';

    ViewPort* view_port = view_port_alloc();
    view_port_draw_callback_set(view_port, crypto_selftest_draw_callback, app);
    view_port_input_callback_set(view_port, crypto_selftest_input_callback, app);

    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, view_port, GuiLayerFullscreen);

    Storage* storage = furi_record_open(RECORD_STORAGE);
    bool pass = crypto_selftest_run(storage, app->summary_line1, app->summary_line2);
    app->pass = pass;
    app->wrote_file = true;
    furi_record_close(RECORD_STORAGE);

    view_port_update(view_port);

    bool running = true;
    InputEvent event;
    while(running) {
        if(furi_message_queue_get(app->input_queue, &event, FuriWaitForever) == FuriStatusOk) {
            if(event.key == InputKeyBack && event.type == InputTypeShort) {
                running = false;
            }
        }
    }

    gui_remove_view_port(gui, view_port);
    furi_record_close(RECORD_GUI);
    view_port_free(view_port);
    furi_message_queue_free(app->input_queue);
    free(app);

    return 0;
}
