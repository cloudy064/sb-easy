#include "test.h"
#include "sb/agent_config.h"
#include "sb/config_renderer.h"
#include "sb/node_dns.h"
#include "sb/proxy_parser.h"

#define BOOT "{\"type\":\"udp\",\"tag\":\"boot\",\"server\":\"192.0.2.1\"}"
#define EXTRA "{\"type\":\"tcp\",\"tag\":\"extra\",\"server\":\"resolver.example.test\"," \
              "\"domain_resolver\":\"boot\"}"
#define DEFAULT_ROUTE "\"route\":{\"default_domain_resolver\":{\"server\":\"boot\",\"strategy\":\"prefer_ipv4\"}}"
#define NODE "{\"type\":\"socks\",\"tag\":\"node\",\"server\":\"a.nodes.example.test\",\"server_port\":1080"
#define RESOLVED NODE ",\"domain_resolver\":\"extra\"}"

static sbj *node_at(sbj *config, size_t i) {
    return sbj_arr_at(sbj_get(config, "outbounds"), i);
}

TEST(node_dns_profile_only_infers_static_direct_rules_and_is_idempotent) {
    sbj *config = sbj_parse_cstr(
        "{\"dns\":{\"servers\":[" BOOT "," EXTRA ","
        "{\"tag\":\"remote\",\"type\":\"tcp\",\"server\":\"192.0.2.1\",\"detour\":\"node\"},"
        "{\"type\":\"fakeip\",\"tag\":\"fake\"}],\"rules\":["
        "{\"domain_suffix\":\"example.test\",\"query_type\":\"A\",\"server\":\"boot\"},"
        "{\"domain_suffix\":\"example.test\",\"invert\":true,\"server\":\"boot\"},"
        "{\"domain_suffix\":[\"Nodes.Example.Test.\"],\"server\":\"extra\",\"action\":\"route\"},"
        "{\"domain\":[\"only.example.test\"],\"server\":\"extra\"},"
        "{\"domain\":\"fake.example.test\",\"server\":\"fake\"},"
        "{\"domain\":\"web.example.test\",\"server\":\"remote\"}]},"
        DEFAULT_ROUTE ",\"outbounds\":[" NODE "},"
        "{\"server\":\"Nodes.example.test\"},{\"server\":\"badnodes.example.test\"},"
        "{\"server\":\"only.example.test\"},{\"server\":\"not.only.example.test\"},"
        "{\"server\":\"web.example.test\"},{\"server\":\"fake.example.test\"},"
        "{\"server\":\"192.0.2.1\"},{\"server\":\"a.nodes.example.test\",\"detour\":\"node\"},"
        "{\"server\":\"b.nodes.example.test\",\"domain_resolver\":{\"server\":\"boot\",\"disable_cache\":true}}]}");
    REQUIRE(config);
    sb_err err = {0};
    sbj *original = sbj_clone(config);
    size_t changes = 0;
    REQUIRE(sb_node_dns_apply_tracked(config, &changes, &err) == 0);
    CHECK_EQ_INT(changes, 3);
    for (size_t i = 0; i < 10; ++i) {
        if (i == 0 || i == 1 || i == 3)
            CHECK_STR(sbj_get_str(node_at(config, i), "domain_resolver", ""), "extra");
        else CHECK(sbj_equal(node_at(config, i), node_at(original, i)));
    }
    CHECK(sbj_equal(sbj_get(config, "route"), sbj_get(original, "route")));
    CHECK(sbj_equal(sbj_get(config, "dns"), sbj_get(original, "dns")));
    sbj *once = sbj_clone(config);
    CHECK_EQ_INT(sb_node_dns_apply(config, &err), 0);
    CHECK(sbj_equal(once, config));
    sbj_free(once); sbj_free(original); sbj_free(config);
}

TEST(node_dns_imported_resolver_chain_preserves_options_and_isolates_collisions) {
    const char *body = "{\"dns\":{\"servers\":[" BOOT "," EXTRA "]},\"outbounds\":["
        NODE ",\"domain_resolver\":{\"server\":\"extra\",\"disable_cache\":true}}]}";
    sb_err err = {0};
    sb_proxy_import parsed;
    REQUIRE(sb_parse_subscription_report(body, strlen(body), &parsed, &err) == 0);
    REQUIRE(parsed.nodes.len == 1);
    sbj *config = sbj_parse_cstr("{\"dns\":{\"servers\":[" BOOT ","
        "{\"tag\":\"extra\",\"type\":\"tcp\",\"server\":\"192.0.2.5\"}]},"
        DEFAULT_ROUTE ",\"outbounds\":[" NODE "},{\"server\":\"b.nodes.example.test\"},"
        "{\"server\":\"c.nodes.example.test\"}]}");
    const sbj *metadata = sbj_get(parsed.nodes.items[0].protocol_config, "_sb_node_dns");
    REQUIRE(metadata);
    for (size_t i = 0; i < 3; ++i) sbj_set(node_at(config, i), "_sb_node_dns", sbj_clone(metadata));
    sbj *other = sbj_get(node_at(config, 2), "_sb_node_dns");
    sbj_set_str(sbj_arr_at(sbj_get(other, "servers"), 0), "server", "second.example.test");
    sb_proxy_import_free(&parsed);
    REQUIRE(sb_node_dns_apply(config, &err) == 0);
    sbj *servers = sbj_get(sbj_get(config, "dns"), "servers");
    CHECK_EQ_INT(sbj_arr_len(servers), 5);
    CHECK_STR(sbj_get_str(sbj_arr_at(servers, 1), "server", NULL), "192.0.2.5");
    sbj *ref = sbj_get(node_at(config, 0), "domain_resolver");
    CHECK(sbj_get_bool(ref, "disable_cache", false));
    CHECK_STR(sbj_get_str(ref, "server", NULL), sbj_get_str(sbj_arr_at(servers, 3), "tag", NULL));
    CHECK_STR(sbj_get_str(sbj_arr_at(servers, 3), "domain_resolver", NULL),
              sbj_get_str(sbj_arr_at(servers, 2), "tag", NULL));
    CHECK(sbj_equal(ref, sbj_get(node_at(config, 1), "domain_resolver")));
    CHECK(!sbj_equal(ref, sbj_get(node_at(config, 2), "domain_resolver")));
    sbj *before = sbj_clone(config);
    CHECK_EQ_INT(sb_node_dns_apply(config, &err), 0);
    CHECK(sbj_equal(config, before));
    char *text = sbj_dump(config, -1);
    CHECK(strstr(text, "_sb_node_dns") == NULL);
    free(text); sbj_free(before); sbj_free(config);
}

static void invalid(const char *text, const char *reason) {
    sbj *config = sbj_parse_cstr(text);
    REQUIRE(config);
    sb_err err = {0};
    CHECK_EQ_INT(sb_node_dns_validate_config(config, &err), -1);
    CHECK_EQ_INT(err.code, SB_ERR_VALIDATION);
    CHECK_CONTAINS(err.msg, reason);
    CHECK(!strstr(err.msg, "example.test"));
    sbj_free(config);
}

TEST(node_dns_missing_fake_duplicate_and_selector_cycles) {
    invalid("{\"outbounds\":[" RESOLVED "]}", "not found");
    invalid("{\"outbounds\":[" RESOLVED "],\"dns\":{\"servers\":[{\"type\":\"fakeip\",\"tag\":\"extra\"}]}}", "FakeIP");
    invalid("{\"outbounds\":[" RESOLVED "],\"dns\":{\"servers\":[" EXTRA "," EXTRA "]}}", "Duplicate");
    invalid("{\"outbounds\":[" RESOLVED "],\"dns\":{\"servers\":[" EXTRA ","
        "{\"tag\":\"boot\",\"domain_resolver\":\"extra\"}]}}", "loop");
    invalid("{\"outbounds\":[" RESOLVED ",{\"type\":\"selector\",\"tag\":\"group\","
        "\"outbounds\":[\"direct\",\"node\"]}],\"dns\":{\"servers\":[{\"tag\":\"extra\","
        "\"type\":\"tcp\",\"server\":\"192.0.2.2\",\"detour\":\"group\"}]}}", "loop");
    invalid("{\"outbounds\":[" NODE "}]," DEFAULT_ROUTE ",\"dns\":{\"servers\":["
        "{\"tag\":\"boot\",\"type\":\"tcp\",\"server\":\"192.0.2.2\",\"detour\":\"node\"}]}}", "loop");
    invalid("{\"outbounds\":[" NODE "}],\"dns\":{\"servers\":["
        "{\"type\":\"tcp\",\"server\":\"192.0.2.2\",\"detour\":\"node\"}]}}", "loop");
}

TEST(node_dns_agent_tag_namespace_and_same_address_replacement) {
    const char *input = "{\"dns\":{\"servers\":[" BOOT "," EXTRA "],\"final\":\"extra\"},"
        DEFAULT_ROUTE ",\"outbounds\":[{\"type\":\"http\",\"tag\":\"extra\","
        "\"server\":\"same.example.test\",\"domain_resolver\":\"extra\"}]}";
    sb_agent_config_options options;
    sb_agent_config_options_init(&options);
    sbj_set(options.outbound_overrides, "extra", sbj_parse_cstr(
        "{\"type\":\"socks\",\"tag\":\"renamed\",\"server\":\"same.example.test\"}"));
    sb_err err = {0};
    char *output = sb_prepare_agent_config(input, strlen(input), &options, &err);
    REQUIRE(output);
    sbj *config = sbj_parse_cstr(output);
    CHECK_STR(sbj_get_str(node_at(config, 0), "tag", NULL), "renamed");
    CHECK_STR(sbj_get_str(node_at(config, 0), "domain_resolver", NULL), "extra");
    CHECK_STR(sbj_get_str(sbj_get(config, "dns"), "final", NULL), "extra");
    sbj_free(config); free(output);
    sb_agent_config_options_free(&options);
}

TEST(node_dns_profile_fills_only_the_missing_direct_bootstrap) {
    sbj *config = sbj_parse_cstr("{\"dns\":{\"servers\":[" BOOT ","
        "{\"tag\":\"extra\",\"type\":\"tcp\",\"server\":\"resolver.example.test\"}],"
        "\"rules\":[{\"domain_suffix\":[\"nodes.example.test\"],\"server\":\"extra\"}]},"
        DEFAULT_ROUTE ",\"outbounds\":[" NODE "}]}");
    sb_err err = {0};
    REQUIRE(sb_node_dns_apply(config, &err) == 0);
    CHECK_STR(sbj_get_str(node_at(config, 0), "domain_resolver", ""), "extra");
    const sbj *server = sbj_arr_at(sbj_get(sbj_get(config, "dns"), "servers"), 1);
    CHECK(sbj_equal(sbj_get(server, "domain_resolver"), sbj_get(sbj_get(config, "route"), "default_domain_resolver")));
    sbj_free(config);
    invalid("{\"outbounds\":[" RESOLVED "],\"dns\":{\"servers\":["
        "{\"tag\":\"extra\",\"type\":\"tcp\",\"server\":\"resolver.example.test\"}]}}", "direct bootstrap");
}
