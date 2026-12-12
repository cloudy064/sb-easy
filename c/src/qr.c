#include "sb/qr.h"

#include <qrcodegen.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The qrcodegen::data_too_long message QrCode::encodeSegments() throws after
 * trying version 40 at ECC MEDIUM with the single segment makeSegments()
 * picks (numeric, alphanumeric or byte mode). */
static void qr_too_long(const char *text, sb_err *err) {
    size_t n = strlen(text);
    int count_bits;
    size_t data_bits;
    if (qrcodegen_isNumeric(text)) {
        count_bits = 14;
        data_bits = n / 3U * 10U + (n % 3U ? n % 3U * 3U + 1U : 0U);
    } else if (qrcodegen_isAlphanumeric(text)) {
        count_bits = 13;
        data_bits = n / 2U * 11U + n % 2U * 6U;
    } else {
        count_bits = 16;
        data_bits = n * 8U;
    }
    const int capacity_bits = 2334 * 8; /* getNumDataCodewords(40, MEDIUM) * 8 */
    if (n >= ((size_t)1 << count_bits) || data_bits > (size_t)(INT32_MAX - 4 - count_bits))
        sb_fail(err, SB_ERR_GENERIC, "Segment too long");
    else
        sb_fail(err, SB_ERR_GENERIC, "Data length = %zu bits, Max capacity = %d bits",
                data_bits + 4U + (size_t)count_bits, capacity_bits);
}

char *sb_qr_svg_for_text(const char *text, sb_err *err) {
    const char *value = text ? text : "";
    uint8_t *qrcode = sb_xmalloc(qrcodegen_BUFFER_LEN_MAX);
    uint8_t *temporary = sb_xmalloc(qrcodegen_BUFFER_LEN_MAX);
    /* QrCode::encodeText(text, Ecc::MEDIUM): versions 1..40, automatic mask,
     * ECC boosted when it fits. */
    bool encoded = qrcodegen_encodeText(value, temporary, qrcode, qrcodegen_Ecc_MEDIUM,
                                        qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX,
                                        qrcodegen_Mask_AUTO, true);
    free(temporary);
    if (!encoded) {
        free(qrcode);
        qr_too_long(value, err);
        return NULL;
    }
    enum { border = 4 };
    int size = qrcodegen_getSize(qrcode);
    sb_buf svg = {0};
    sb_buf_printf(&svg,
                  "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
                  "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\" "
                  "shape-rendering=\"crispEdges\">"
                  "<rect width=\"100%%\" height=\"100%%\" fill=\"#fff\"/>"
                  "<path d=\"",
                  size + border * 2, size + border * 2);
    char module[48];
    for (int y = 0; y < size; ++y) {
        for (int x = 0; x < size; ++x) {
            if (!qrcodegen_getModule(qrcode, x, y)) continue;
            int length = snprintf(module, sizeof module, "M%d,%dh1v1h-1z", x + border, y + border);
            sb_buf_append(&svg, module, (size_t)length);
        }
    }
    sb_buf_puts(&svg, "\" fill=\"#000\"/></svg>");
    free(qrcode);
    return sb_buf_detach(&svg);
}
