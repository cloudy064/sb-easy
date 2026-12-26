/* Offline release microbenchmarks. Include the private aggregator to measure
 * the same work in both trees without starting a proxy or timing a socket. */
#include "agent_clash.c"
#include "sb/config_renderer.h"
#include "sb/proxy_parser.h"
#include "lite.h"

enum { N = 4096, SAMPLES = 15 };
static sb_proxy_node_vec nodes;
static sbj *connections, *state;
static sb_buf subscription;
static sb_agent_clash telemetry;
static const lite_options options = {.listen = "127.0.0.1", .port = 8888, .ingress = "mixed"};

static void prepare(void) {
    connections = sbj_array();
    sb_buf_puts(&subscription, "[");
    for (int i = 0; i < N; ++i) {
        sb_proxy_node *node = sb_proxy_node_vec_push(&nodes);
        free(node->tag);
        node->tag = sb_asprintf("Edge %04d", (i * 2659) % N);
        node->tag_len = strlen(node->tag);
        sb_str_set(&node->type, "socks");
        node->type_len = strlen(node->type);
        sb_str_set(&node->server, "proxy.example.org");
        node->server_len = strlen(node->server);
        node->server_port = 1080;
        sb_buf_printf(&subscription, "%s{\"type\":\"socks\",\"server\":\"proxy.example.org\","
                       "\"tag\":\"%s\",\"server_port\":1080}", i ? "," : "", node->tag);
        for (int j = 0; j < 2; ++j) {
            sbj *c = sbj_object(), *meta = sbj_object();
            sbj_set(c, "id", sbj_str_take(sb_asprintf("cid-%d-%d", i, j)));
            sbj_set(meta, "host", sbj_str_take(sb_asprintf("site-%d.example.org", i % 256)));
            sbj_set(c, "metadata", meta);
            sbj_set_int(c, "upload", 20);
            sbj_set_int(c, "download", 100);
            sbj_arr_push(connections, c);
        }
    }
    sb_buf_puts(&subscription, "]");
    state = sbj_parse_cstr("{\"agent_settings\":{\"lite\":{\"mode\":\"direct\"}},\"config\":{}}");
    sbj *all = sb_config_generate_outbounds(nodes.items, nodes.len, NULL);
    sbj_arr_push(all, sbj_parse_cstr("{\"type\":\"direct\",\"tag\":\"direct\"}"));
    sbj_set(sbj_get(state, "config"), "outbounds", all);
}

static void render(void) {
    sbj *out = sb_config_generate_outbounds(nodes.items, nodes.len, NULL);
    if (sbj_arr_len(out) != N + 1) abort();
    sbj_free(out);
}

static void parse(void) {
    sb_proxy_import report;
    if (sb_parse_subscription_report(subscription.p, subscription.len, &report, NULL) ||
        report.nodes.len != N || report.skipped.len) abort();
    sb_proxy_import_free(&report);
}

static void aggregate(void) {
    sbj *stats = update_domain_route_stats(&telemetry, connections, NULL);
    const sbj *row = sbj_arr_at(stats, 0);
    if (sbj_arr_len(stats) != 256 || sbj_get_int(row, "connection_count", 0) != 32 ||
        sbj_get_int(row, "downlink_total", 0) != 3200) abort();
    sbj_free(stats);
}

static void direct(void) {
    sbj *config = lite_compile(&options, state);
    if (sbj_arr_len(sbj_get(config, "outbounds")) != 1) abort();
    sbj_free(config);
}

static int compare(const void *a, const void *b) {
    double d = *(const double *)a - *(const double *)b;
    return (d > 0) - (d < 0);
}

static void measure(const char *name, void (*run)(void)) {
    double values[SAMPLES];
    run();
    run();
    for (int i = 0; i < SAMPLES; ++i) {
        struct timespec start, end;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &start);
        run();
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &end);
        values[i] = (end.tv_sec - start.tv_sec) * 1e3 + (end.tv_nsec - start.tv_nsec) * 1e-6;
    }
    qsort(values, SAMPLES, sizeof *values, compare);
    printf("%-22s median %.3f ms\n", name, values[SAMPLES / 2]);
}

int main(void) {
    prepare();
    measure("render 4096", render);
    measure("subscription 4096", parse);
    measure("connections 8192", aggregate);
    measure("lite direct 4096", direct);
    clear_observed(&telemetry);
    free(telemetry.observed);
    while (telemetry.stats_len) erase_stat(&telemetry, telemetry.stats_len - 1);
    free(telemetry.stats);
    sbj_free(connections);
    sbj_free(state);
    sb_buf_free(&subscription);
    sb_proxy_node_vec_free(&nodes);
    return 0;
}
