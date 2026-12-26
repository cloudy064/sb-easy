#include "test.h"

#ifdef __linux__
/* The separately packaged gateway is not linked into sb_core. Exercise its
 * real compiler and URL validation without launching the gateway. */
#include "../lite/files.c"
#include "../lite/config.c"

static const lite_options options = {.listen = "127.0.0.1", .port = 7890, .ingress = "mixed"};

static sbj *snapshot(void) {
    return sbj_parse_cstr(
        "{\"agent_settings\":{\"lite\":{\"mode\":\"direct\"},\"selector_selections\":{\"Proxy\":\"B\"}},"
        "\"config\":{\"route\":{\"final\":\"Proxy\"},\"outbounds\":["
        "{\"type\":\"direct\",\"tag\":\"direct\"},"
        "{\"type\":\"selector\",\"tag\":\"Proxy\",\"outbounds\":[\"A\",\"B\"]},"
        "{\"type\":\"socks\",\"tag\":\"A\"},{\"type\":\"socks\",\"tag\":\"B\"}]}}");
}

TEST(direct_keeps_source_for_later_proxy_and_rules_boot) {
    sbj *state = snapshot();
    REQUIRE(state);
    sbj *original = sbj_clone(state);
    sbj *cfg = lite_compile(&options, state);
    REQUIRE(cfg);
    CHECK_EQ_INT(sbj_arr_len(sbj_get(cfg, "outbounds")), 1);
    CHECK_STR(sbj_get_str(sbj_get(cfg, "route"), "final", ""), "direct");
    sbj_free(cfg);
    CHECK(sbj_equal(state, original));
    sbj_free(original);
    sbj *lite = sbj_get(sbj_get(state, "agent_settings"), "lite");
    const char *modes[] = {"proxy", "rules"};
    for (int i = 0; i < 2; ++i) {
        sbj_set_str(lite, "mode", modes[i]);
        cfg = lite_compile(&options, state);
        REQUIRE(cfg);
        CHECK_STR(sbj_get_str(by_tag(sbj_get(cfg, "outbounds"), "Proxy"), "default", ""), "B");
        sbj_free(cfg);
    }
    sbj_free(state);
}

TEST(direct_still_checks_discarded_nodes_and_requires_real_direct_outbound) {
    sbj *state = snapshot();
    REQUIRE(state);
    sbj *out = sbj_get(sbj_get(state, "config"), "outbounds");
    sbj_set_str(sbj_arr_at(out, 2), "bind_interface", "eth0");
    CHECK(!lite_compile(&options, state));
    sbj_del(sbj_arr_at(out, 2), "bind_interface");
    sbj_set_str(sbj_arr_at(out, 0), "type", "socks");
    CHECK(!lite_compile(&options, state));
    sbj_set(sbj_get(state, "config"), "outbounds", sbj_array());
    CHECK(!lite_compile(&options, state));
    sbj_free(state);
}
#endif
