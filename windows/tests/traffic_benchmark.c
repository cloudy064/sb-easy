#include "../service/traffic.h"
#include <stdio.h>
#include <stdlib.h>

/* Three warmups, then milliseconds per update of an unchanged set of live connections. */
enum { TOTAL = 1024, DISTINCT = 256 };
static sbj *snapshot(int sample) {
    sbj *root = sbj_object(), *rows = sbj_array();
    sbj_set_int(root, "uploadTotal", TOTAL * sample);
    sbj_set_int(root, "downloadTotal", TOTAL * 2 * sample);
    for (int i = 0; i < TOTAL; ++i) {
        char id[32], host[40];
        snprintf(id, sizeof id, "connection-%06d", i);
        snprintf(host, sizeof host, "node-%d.test", i % DISTINCT);
        sbj *row = sbj_object(), *metadata = sbj_object();
        sbj_set_str(row, "id", id);
        sbj_set_int(row, "upload", sample);
        sbj_set_int(row, "download", 2 * sample);
        sbj_set_str(metadata, "process", "browser.exe");
        sbj_set_str(metadata, "host", host);
        sbj_set(row, "metadata", metadata);
        sbj_arr_push(rows, row);
    }
    sbj_set(root, "connections", rows);
    return root;
}

int main(void) {
    LARGE_INTEGER frequency, start, finish;
    QueryPerformanceFrequency(&frequency);
    sbw_traffic *t = sbw_traffic_new();
    for (int i = 1; i <= 18; ++i) {
        sbj *input = snapshot(i);
        QueryPerformanceCounter(&start);
        sbw_traffic_record(t, input, 100);
        QueryPerformanceCounter(&finish);
        if (i > 3) printf("%.3f\n", (double)(finish.QuadPart - start.QuadPart) * 1000.0 / (double)frequency.QuadPart);
        sbj_free(input);
        sbj *out = sbw_traffic_snapshot(t);
        const sbj *rows = sbj_get(out, "rows");
        if (sbj_arr_len(rows) != DISTINCT) abort();
        for (size_t j = 0; j < sbj_arr_len(rows); ++j)
            if (sbj_get_int(sbj_arr_at(rows, j), "download", -1) != 2 * i * (TOTAL / DISTINCT)) abort();
        sbj_free(out);
    }
    sbw_traffic_free(t);
}
