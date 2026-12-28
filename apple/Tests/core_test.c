#include "SBEasyCore.h"
#include "sb/json.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static const char *subscriptions =
    "[{\"id\":\"alpha\",\"nodes\":[{\"type\":\"trojan\",\"tag\":\"one\",\"server\":\"proxy.example\","
    "\"server_port\":443,\"password\":\"fixture\",\"tls\":{\"enabled\":true,\"server_name\":\"proxy."
    "example\"}}]}]";
static size_t find_rule(const sbj *rules, const char *key) {
    for (size_t i = 0; i < sbj_arr_len(rules); ++i)
        if (sbj_get(sbj_arr_at(rules, i), key))
            return i;
    return SIZE_MAX;
}
static void check_import_names(void) {
    char *error = NULL;
    sb_buf body = {0};
    for (unsigned i = 0; i < 257; ++i) {
        const char *tag = i == 1 ? "region (2)" : i == 3 ? "region (4)" : "region";
        sb_buf_printf(&body, "trojan://fixture@node-%u.example:443#%s\n", i, tag);
    }
    char *output = sba_import_subscription(body.p, body.len, &error);
    assert(output && !error);
    sbj *parsed = sbj_parse_cstr(output);
    const sbj *nodes = sbj_get(parsed, "nodes");
    assert(sbj_arr_len(nodes) == 256);
    assert(sbj_get_int(sbj_get(parsed, "report"), "skipped", 0) == 1);
    assert(sbj_string_is(sbj_get(sbj_arr_at(nodes, 0), "tag"), "region"));
    for (unsigned i = 1; i < 256; ++i) {
        char expected[32];
        snprintf(expected, sizeof expected, "region (%u)", i + 1);
        assert(sbj_string_is(sbj_get(sbj_arr_at(nodes, i), "tag"), expected));
    }
    sbj_free(parsed);
    sba_free(output);
    sb_buf_free(&body);
}

static void check_node_dns(void) {
    char *error = NULL;
    const char body[] =
        "dns:\n  nameserver-policy:\n    '+.nodes.test': tcp://resolver.example.test:8053\n"
        "proxies:\n  - {name: special, type: http, server: a.nodes.test, port: 1080}\n"
        "  - {name: ordinary, type: http, server: a.other.test, port: 1080}\n";
    char *raw = sba_import_subscription(body, strlen(body), &error);
    assert(raw && !error);
    sbj *imported = sbj_parse_cstr(raw);
    sba_free(raw);
    char *report = sbj_dump(sbj_get(imported, "report"), -1);
    assert(!strstr(report, "resolver.example.test"));
    free(report);
    sbj *list = sbj_array(), *sub = sbj_object();
    sbj_set_str(sub, "id", "sample");
    sbj_set(sub, "nodes", sbj_take(imported, "nodes"));
    sbj_arr_push(list, sub);
    sbj_free(imported);
    char *cached = sbj_dump(list, -1);
    sbj_free(list);
    const char *settings = "{\"local_groups\":[{\"id\":\"site\",\"name\":\"Site\","
                           "\"domains\":[\"other.test\"],\"outbound\":\"local-sample/special\"}]}";
    char *runtime = sba_build_runtime(NULL, cached, settings, "", &error);
    assert(runtime && !error && !strstr(runtime, "_sb_node_dns"));
    sbj *config = sbj_parse_cstr(runtime);
    sba_free(runtime);
    const sbj *nodes = sbj_get(config, "outbounds");
    const sbj *resolver = sbj_get(sbj_arr_at(nodes, 0), "domain_resolver");
    assert(sbj_is_string(resolver));
    assert(!sbj_has(sbj_arr_at(nodes, 1), "domain_resolver"));
    const sbj *servers = sbj_get(sbj_get(config, "dns"), "servers");
    const sbj *special = NULL;
    for (size_t i = 0; i < sbj_arr_len(servers); ++i) {
        const sbj *server = sbj_arr_at(servers, i);
        if (sbj_equal(sbj_get(server, "tag"), resolver)) special = server;
    }
    assert(sbj_string_is(sbj_get(special, "server"), "resolver.example.test"));
    assert(sbj_string_is(sbj_get(special, "domain_resolver"), "sb-easy-apple-bootstrap"));
    assert(!sbj_has(special, "detour"));
    sbj_free(config);

    const char *managed =
        "{\"outbounds\":[{\"type\":\"http\",\"tag\":\"edge\",\"server\":\"a.nodes.test\","
        "\"server_port\":1080,\"domain_resolver\":{\"server\":\"fixed\",\"strategy\":\"ipv4_only\"}}],"
        "\"route\":{\"final\":\"edge\",\"default_domain_resolver\":\"boot\"},"
        "\"dns\":{\"servers\":[{\"tag\":\"boot\",\"type\":\"udp\",\"server\":\"192.0.2.1\"},"
        "{\"tag\":\"fixed\",\"type\":\"tcp\",\"server\":\"192.0.2.2\"}]}}";
    runtime = sba_build_runtime(managed, cached, "{}", "", &error);
    free(cached);
    assert(runtime && !error);
    config = sbj_parse_cstr(runtime);
    sba_free(runtime);
    const sbj *explicit_ref = sbj_get(sbj_arr_at(sbj_get(config, "outbounds"), 0), "domain_resolver");
    assert(sbj_string_is(sbj_get(explicit_ref, "server"), "fixed"));
    assert(sbj_string_is(sbj_get(explicit_ref, "strategy"), "ipv4_only"));
    assert(sbj_string_is(sbj_get(sbj_get(config, "route"), "default_domain_resolver"), "boot"));
    sbj_free(config);

    const char *loop =
        "{\"outbounds\":[{\"type\":\"http\",\"tag\":\"edge\",\"server\":\"a.nodes.test\","
        "\"server_port\":1080,\"domain_resolver\":\"recursive\"}],\"route\":{\"final\":\"edge\"},"
        "\"dns\":{\"servers\":[{\"tag\":\"recursive\",\"type\":\"tcp\","
        "\"server\":\"192.0.2.1\",\"detour\":\"edge\"}]}}";
    assert(!sba_build_runtime(loop, "[]", "{}", "", &error));
    assert(error && strstr(error, "DNS") && !strstr(error, "a.nodes.test"));
    sba_free(error);
}

int main(int argc, char **argv) {
    check_node_dns();
    check_import_names();
    char *error = NULL;
    const char *uri = "trojan://fixture@proxy.example:443?security=tls#one\ntrojan://"
                      "other@proxy.example:443?security=tls#one";
    char *import = sba_import_subscription(uri, strlen(uri), &error);
    assert(import && !error);
    sbj *j = sbj_parse_cstr(import);
    assert(sbj_arr_len(sbj_get(j, "nodes")) == 2);
    sbj_free(j);
    sba_free(import);
    const char *b64 = "dHJvamFuOi8vZml4dHVyZUBwcm94eS5leGFtcGxlOjQ0Mz9zZWN1cml0eT10bHMjb25l";
    import = sba_import_subscription(b64, strlen(b64), &error);
    assert(import && !error);
    sba_free(import);
    assert(!sba_import_subscription("garbage", 7, &error));
    sba_free(error);
    error = NULL;
    const char *settings = "{\"local_groups\":[{\"id\":\"work\",\"name\":\"Work\",\"domains\":[\"example."
                           "org\"],\"outbound\":\"local-alpha/one\"}]}";
    char *runtime = sba_build_runtime(NULL, subscriptions, settings, "", &error);
    assert(runtime && !error);
    j = sbj_parse_cstr(runtime);
    assert(sbj_arr_len(sbj_get(j, "inbounds")) == 1);
    assert(sbj_string_is(sbj_get(sbj_get(j, "route"), "final"), "sb-easy-apple-default"));
    sbj_free(j);
    if (argc > 1) {
        FILE *f = fopen(argv[1], "wb");
        assert(f);
        assert(fwrite(runtime, 1, strlen(runtime), f) == strlen(runtime));
        assert(!fclose(f));
    }
    sba_free(runtime);
    const char *managed = "{\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}],\"route\":{\"final\":"
                          "\"direct\",\"rules\":[{\"domain_suffix\":[\"central.test\"],\"outbound\":"
                          "\"direct\"},{\"ip_cidr\":[\"10.0.0.0/8\"],\"outbound\":\"direct\"}]}}";
    runtime = sba_build_runtime(managed, subscriptions, settings, "2001:db8::1", &error);
    assert(runtime && !error);
    j = sbj_parse_cstr(runtime);
    const sbj *rules = sbj_get(sbj_get(j, "route"), "rules");
    assert(find_rule(rules, "ip_cidr") < find_rule(rules, "domain_suffix"));
    assert(strstr(runtime, "2001:db8::1/128"));
    sbj_free(j);
    sba_free(runtime);
    const char *tailscale = "{\"endpoints\":[{\"type\":\"tailscale\",\"tag\":\"tailnet\",\"auth_key\":\"fixture-auth\",\"state_directory\":\"/remote/path\",\"system_interface\":true,\"taildrop_directory\":\"/remote/drop\",\"ssh_server\":{\"enabled\":true}}],\"outbounds\":[{\"type\":\"direct\",\"tag\":\"direct\"}],\"route\":{\"final\":\"direct\",\"rules\":[{\"ip_cidr\":[\"100.64.0.0/10\"],\"outbound\":\"tailnet\"}]}}";
    runtime = sba_build_runtime(tailscale, subscriptions, settings, "", &error);
    assert(runtime && !error);
    j = sbj_parse_cstr(runtime);
    const sbj *endpoint = sbj_arr_at(sbj_get(j, "endpoints"), 0);
    const char *state = sbj_get_str(endpoint, "state_directory", "");
    assert(!strncmp(state, "tailscale/", 10) && strlen(state) == 74);
    assert(!sbj_get_bool(endpoint, "system_interface", true));
    assert(!sbj_has(endpoint, "ssh_server") && !sbj_has(endpoint, "taildrop_directory"));
    assert(sbj_string_is(sbj_get(endpoint, "auth_key"), "fixture-auth"));
    assert(strstr(runtime, "100.64.0.0/10") && !strstr(runtime, "/remote/"));
    sbj_free(j);
    sba_free(runtime);
    sbj *tailnet_source = sbj_parse_cstr(tailscale);
    sbj *ingress = sbj_object();
    sbj_set_str(ingress, "inbound", "tailnet");
    sbj_set_str(ingress, "outbound", "direct");
    sbj_arr_insert(sbj_get(sbj_get(tailnet_source, "route"), "rules"), 0, ingress);
    char *tailnet_text = sbj_dump(tailnet_source, -1);
    runtime = sba_build_runtime(tailnet_text, subscriptions, settings, "", &error);
    assert(runtime && !error);
    j = sbj_parse_cstr(runtime);
    rules = sbj_get(sbj_get(j, "route"), "rules");
    assert(find_rule(rules, "inbound") < find_rule(rules, "ip_cidr"));
    sbj_free(j);
    sba_free(runtime);
    free(tailnet_text);
    sbj_free(tailnet_source);
    assert(!sba_build_runtime(NULL, subscriptions, "{\"selected_tag\":\"missing\"}", "", &error));
    sba_free(error);
    error = NULL;
    assert(!sba_build_runtime(NULL, "[]", "{}", "", &error));
    sba_free(error);
    error = NULL;
    assert(!sba_build_runtime(managed, subscriptions, "{}", "999.999.999.999", &error));
    sba_free(error);
    error = NULL;
    assert(!sba_build_runtime("{\"services\":{}}", subscriptions, "{}", "", &error));
    sba_free(error);
    error = NULL;
    assert(
        !sba_build_runtime("{\"route\":{\"rule_set\":[{\"type\":\"local\",\"path\":\"/private/secret\"}]}}",
                           subscriptions, "{}", "", &error));
    sba_free(error);
    error = NULL;
    assert(!sba_validate_settings("{\"local_groups\":[{\"id\":\"a\",\"name\":\"A\",\"outbound\":\"x\","
                                  "\"domains\":[\"example.org\",\"sub.example.org\"]}]}",
                                  &error));
    sba_free(error);
    char *metadata = sba_subscription_metadata("upload=10; download=20; total=100; expire=200", 100);
    j = sbj_parse_cstr(metadata);
    assert(sbj_get_bool(j, "available", false));
    assert(sbj_get_int(j, "remaining_bytes", 0) == 70);
    sbj_free(j);
    sba_free(metadata);
    metadata = sba_subscription_metadata("upload=10; upload=20", 100);
    j = sbj_parse_cstr(metadata);
    assert(!sbj_get_bool(j, "available", true));
    sbj_free(j);
    sba_free(metadata);
    metadata = sba_subscription_metadata("expire=200", 100);
    j = sbj_parse_cstr(metadata);
    assert(sbj_get_bool(j, "available", false));
    assert(!sbj_get(j, "used_bytes") && !sbj_get(j, "remaining_bytes"));
    sbj_free(j);
    sba_free(metadata);
    /* A small YAML anchor must not expand a multi-megabyte proxy value. */
    sb_buf bomb = {0};
    sb_buf_puts(&bomb, "payload: &payload ");
    for (size_t i = 0; i < 16384; ++i)
        sb_buf_putc(&bomb, 'a');
    sb_buf_puts(&bomb, "\nproxies:\n- type: trojan\n  name: bounded\n  server: proxy.example\n  port: 443\n  "
                       "password: fixture\n  nested: [");
    for (size_t i = 0; i < 200; ++i)
        sb_buf_puts(&bomb, i ? ",*payload" : "*payload");
    sb_buf_puts(&bomb, "]\n");
    error = NULL;
    assert(!sba_import_subscription(bomb.p, bomb.len, &error));
    sba_free(error);
    sb_buf_free(&bomb);
    sb_buf_puts(&bomb, "trojan://fixture@proxy.example:443#one\n");
    for (size_t i = 0; i < 8193; ++i)
        sb_buf_puts(&bomb, "# comment\n");
    error = NULL;
    assert(!sba_import_subscription(bomb.p, bomb.len, &error));
    sba_free(error);
    sb_buf_free(&bomb);
    sb_buf_puts(&bomb, "proxies: [");
    for (size_t i = 0; i < 65; ++i)
        sb_buf_putc(&bomb, '[');
    sb_buf_puts(&bomb, "null");
    for (size_t i = 0; i < 66; ++i)
        sb_buf_putc(&bomb, ']');
    error = NULL;
    assert(!sba_import_subscription(bomb.p, bomb.len, &error));
    sba_free(error);
    sb_buf_free(&bomb);
    puts("Apple C runtime/import contracts passed");
    return 0;
}
