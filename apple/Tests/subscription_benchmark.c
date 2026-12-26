#include "SBEasyCore.h"
#include "sb/json.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int compare_ticks(const void* a, const void* b) {
    return (*(const clock_t*)a > *(const clock_t*)b) -
           (*(const clock_t*)a < *(const clock_t*)b);
}
static void run_import(int duplicate) {
    sb_buf body = {0};
    sb_buf_puts(&body, "[");
    for (unsigned i = 1; i <= 256; ++i) {
        sb_buf_printf(&body, "%s{\"type\":\"trojan\",\"tag\":\"region",
                      i == 1 ? "" : ",");
        if (!duplicate)
            sb_buf_printf(&body, "-%u", i);
        sb_buf_printf(&body,
                      "\",\"server\":\"node-%u.example\",\"server_port\":443,"
                      "\"password\":\"fixture\",\"tls\":{\"enabled\":true,\"server_"
                      "name\":\"example.com\"}}",
                      i);
    }
    sb_buf_puts(&body, "]");
    clock_t samples[31];
    for (int i = -5; i < 31; ++i) {
        clock_t start = clock();
        for (int j = 0; j < 3; ++j) {
            char* error = NULL;
            char* output = sba_import_subscription(body.p, body.len, &error);
            if (!output || error)
                abort();
            if (i == -5 && j == 0) {
                sbj* parsed = sbj_parse_cstr(output);
                const sbj* nodes = sbj_get(parsed, "nodes");
                if (sbj_arr_len(nodes) != 256 ||
                    !sbj_string_is(sbj_get(sbj_arr_at(nodes, 255), "tag"),
                                   duplicate ? "region (256)" : "region-256"))
                    abort();
                sbj_free(parsed);
            }
            sba_free(output);
        }
        if (i >= 0)
            samples[i] = clock() - start;
    }
    qsort(samples, 31, sizeof(*samples), compare_ticks);
    printf("JSON import nodes=256 duplicates=%d CPU p50=%.3f ms p90=%.3f ms\n",
           duplicate, samples[15] * 1000.0 / CLOCKS_PER_SEC / 3,
           samples[27] * 1000.0 / CLOCKS_PER_SEC / 3);
    sb_buf_free(&body);
}
int main(void) {
    run_import(0);
    run_import(1);
    return 0;
}
