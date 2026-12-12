#include "test.h"
#include "sb/qr.h"

static void check_digest(const char *svg, const char *expected) {
    char *digest = sb_sha256_hex(svg, strlen(svg));
    CHECK_STR(digest, expected);
    free(digest);
}

static char *repeat(char c, size_t n) {
    char *text = sb_xmalloc(n + 1);
    memset(text, c, n);
    text[n] = '\0';
    return text;
}

TEST(enrollment_qr_svg_and_capacity_limits) {
    sb_err err = {0};
    char *hello = sb_qr_svg_for_text("hello", &err);
    REQUIRE(hello);
    check_digest(hello, "30fc0ee6eaa4f124eafe041706b5d383962f5a0f93b870445c6339ed220c80ec");
    free(hello);

    static const struct {
        char c;
        size_t repeat;
        size_t length;
        const char *sha256;
    } fitting[] = {
        {'x', 0, 3231, "629fa7f02b4b59f5c7666ffecec351ec24d6307dbd4720be90f1b0166a902c5c"},
        {'x', 2331, 237899, "2ae80e6cecc70a38b1df3da2f4f34eacacb34adb706d8a01a4100ff4eb7745b0"},
        {'7', 5596, 225613, "94dfbfd1ed336e2e7327aa5e188112ac899218a919e45b98aad077b1460f028a"},
        {'A', 3391, 230545, "817936a07320d1ce29f7fb0963ffe15d9c56113893f303fc5111e2a1101b3be1"},
    };
    for (size_t i = 0; i < sizeof fitting / sizeof fitting[0]; ++i) {
        char *text = repeat(fitting[i].c, fitting[i].repeat);
        char *svg = sb_qr_svg_for_text(text, &err);
        CHECK(svg && strlen(svg) == fitting[i].length);
        if (svg) check_digest(svg, fitting[i].sha256);
        free(svg);
        free(text);
    }
    static const struct {
        char c;
        size_t repeat;
        const char *message; /* qrcodegen::data_too_long::what() */
    } too_long[] = {
        {'x', 2332, "Data length = 18676 bits, Max capacity = 18672 bits"},
        {'7', 5597, "Data length = 18675 bits, Max capacity = 18672 bits"},
        {'A', 3392, "Data length = 18673 bits, Max capacity = 18672 bits"},
        {'B', 8000, "Data length = 44017 bits, Max capacity = 18672 bits"},
        {'x', 20000, "Data length = 160020 bits, Max capacity = 18672 bits"},
        {'B', 9000, "Segment too long"},
        {'1', 20000, "Segment too long"},
        {'x', 70000, "Segment too long"},
    };
    for (size_t i = 0; i < sizeof too_long / sizeof too_long[0]; ++i) {
        char *text = repeat(too_long[i].c, too_long[i].repeat);
        sb_err_clear(&err);
        char *svg = sb_qr_svg_for_text(text, &err);
        CHECK(svg == NULL);
        free(svg);
        CHECK_EQ_INT(err.code, SB_ERR_GENERIC);
        CHECK_STR(err.msg, too_long[i].message);
        free(text);
    }
}
