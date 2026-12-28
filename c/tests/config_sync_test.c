#include "test.h"
#include "http_test_support.h"
#include "sb/config_etag.h"
#include "sb/config_sync.h"
#include "sb/node_dns.h"
#include "sb/proxy_parser.h"
#include "sb/tailscale.h"

TEST(merge_patch_add_delete_arrays_and_inheritance) {
    sbj *base = sbj_parse_cstr("{\"dns\":{\"final\":\"a\",\"cache\":true},\"rules\":[1,2],\"remove\":1}");
    sbj *patch = sbj_parse_cstr("{\"dns\":{\"final\":\"b\"},\"rules\":[3],\"remove\":null,\"added\":{\"enabled\":false}}");
    sbj *effective = sb_config_merge_patch(base, patch);
    sbj *expected = sbj_parse_cstr("{\"dns\":{\"final\":\"b\",\"cache\":true},\"rules\":[3],\"added\":{\"enabled\":false}}");
    CHECK(sbj_equal(effective, expected));
    sbj *diff = sb_config_merge_diff(base, effective), *again = sb_config_merge_patch(base, diff);
    CHECK(sbj_equal(again, effective));
    sbj_set_bool(sbj_get(base, "dns"), "new_default", true);
    sbj_free(again); again = sb_config_merge_patch(base, patch);
    CHECK(sbj_get_bool(sbj_get(again, "dns"), "new_default", false));
    CHECK(!sbj_has(again, "remove"));
    sbj_free(base); sbj_free(patch); sbj_free(effective); sbj_free(expected); sbj_free(diff); sbj_free(again);
}

static sbj *request_body(const sbj *state, const char *patch) {
    sbj *out = sbj_object();
    sbj_set_int(out, "base_version", sbj_get_int(state, "base_version", 0));
    sbj_set_int(out, "patch_version", sbj_get_int(state, "patch_version", 0));
    sbj_set(out, "patch", sbj_parse_cstr(patch)); sbj_set(out, "agent_settings", sbj_object());
    return out;
}

TEST(http_sync_cas_fanout_reset_and_legacy_download) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK_STR(r.cache_control, "no-store");
    CHECK_EQ_INT(sbj_get_int(r.json, "patch_version", -1), 0);
    CHECK(!sbj_get_bool(r.json, "agent_settings_initialized", true));
    sbj *write = request_body(r.json, "{\"log\":{\"level\":\"debug\"},\"route\":{\"auto_detect_interface\":null}}");
    sbj *settings = sbj_object(); sbj_set(settings, "android_routing", sbj_parse_cstr("{\"version\":1}"));
    sbj_set(write, "agent_settings", settings);
    char *body = sbj_dump(write, -1); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/agent/config-state", body, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200);
    int64_t patch_version = sbj_get_int(r.json, "patch_version", 0); CHECK(patch_version > 0);
    CHECK(sbj_get_bool(r.json, "agent_settings_initialized", false));
    CHECK_STR(sbj_get_str(sbj_get(r.json, "config"), "missing", "fallback"), "fallback");
    CHECK_STR(sbj_get_str(sbj_get(sbj_get(r.json, "config"), "log"), "level", ""), "debug");
    CHECK(!sbj_has(sbj_get(sbj_get(r.json, "config"), "route"), "auto_detect_interface"));
    CHECK(sbj_equal(sbj_get(r.json, "agent_settings"), sbj_get(write, "agent_settings")));
    char *etag = sb_strdup(sbj_get_str(r.json, "etag", ""));
    sbj *effective = sbj_clone(sbj_get(r.json, "config")); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/agent/config-state", body, "legacy-self-token", NULL, &r);
    CHECK_EQ_INT(r.status, 409); sb_test_response_free(&r); free(body); sbj_free(write);
    sb_test_request_ex(&t, "GET", "/api/agent/config", NULL, "legacy-self-token", NULL, &r);
    CHECK_EQ_INT(r.status, 200); CHECK(sbj_equal(r.json, effective));
    /* This download contains only the config. It cannot confirm application
     * of the Android settings that were included in the state response. */
    char *download_etag = sb_config_etag("self", r.body, "contract-seed");
    CHECK_STR(r.etag, download_etag); CHECK(!sb_streq(r.etag, etag)); free(download_etag);
    sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", "/api/config/sing-box/full", NULL, NULL, NULL, &r);
    CHECK_EQ_INT(r.status, 200); CHECK(sbj_equal(r.json, effective));
    sb_test_response_free(&r); free(etag); sbj_free(effective);
    sb_err err = {0}; sb_config_profile p, saved; sb_config_profile_init(&p); sb_config_profile_init(&saved);
    REQUIRE(sb_store_find_profile(t.store, "default", &p, &err) == 1);
    sbj_set_bool(sbj_get_or_object(p.profile, "log"), "disabled", true);
    REQUIRE(sb_store_update_profile(t.store, &p, &saved, &err) == 0);
    sb_config_profile_free(&p); sb_config_profile_free(&saved);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK_EQ_INT(sbj_get_int(r.json, "patch_version", 0), patch_version);
    CHECK(sbj_get_bool(sbj_get(sbj_get(r.json, "config"), "log"), "disabled", false));
    CHECK_STR(sbj_get_str(sbj_get(sbj_get(r.json, "config"), "log"), "level", ""), "debug");
    write = request_body(r.json, "{}"); body = sbj_dump(write, -1); sbj_free(write); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/hosts/self/config-state", body, NULL, NULL, &r);
    REQUIRE(r.status == 200); CHECK(sbj_equal(sbj_get(r.json, "base"), sbj_get(r.json, "config")));
    CHECK(sbj_get_int(r.json, "patch_version", 0) > patch_version);
    CHECK(sbj_get_bool(r.json, "agent_settings_initialized", false));
    sb_test_response_free(&r); free(body); sb_test_server_stop(&t);
}

TEST(http_auth_scope_and_bad_payloads) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "", NULL, &r);
    CHECK_EQ_INT(r.status, 401); sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "wrong", NULL, &r);
    CHECK_EQ_INT(r.status, 401); sb_test_response_free(&r);
    char *viewer = sb_test_token(&t, "ignored", "sync-viewer", "viewer"); REQUIRE(viewer);
    sb_test_request_ex(&t, "GET", "/api/hosts/self/config-state", NULL, viewer, NULL, &r);
    CHECK_EQ_INT(r.status, 403); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/agent/config-state", "{}", "legacy-self-token", NULL, &r);
    CHECK_EQ_INT(r.status, 400); sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); sbj *write = request_body(r.json, "[]");
    char *body = sbj_dump(write, -1); sbj_free(write); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/agent/config-state", body, "legacy-self-token", NULL, &r);
    CHECK_EQ_INT(r.status, 400); sb_test_response_free(&r); free(body); free(viewer); sb_test_server_stop(&t);
}

typedef struct { sb_database *db; const sbj *base; int64_t version; pthread_barrier_t *barrier; bool saved; } sync_race;
static void *race_save(void *arg) {
    sync_race *p = arg; sb_err err = {0}; sbj *patch = sbj_parse_cstr("{\"log\":{\"level\":\"debug\"}}"), *settings = sbj_object();
    pthread_barrier_wait(p->barrier);
    sbj *saved = sb_config_sync_put(p->db, "self", p->base, p->version, p->version, 0, patch, settings, &err);
    p->saved = saved != NULL; sbj_free(saved); sbj_free(patch); sbj_free(settings); return NULL;
}
TEST(concurrent_writes_and_changed_base_do_not_overwrite) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_database *db = sb_store_database(t.store); sb_err err = {0};
    int64_t version = sb_config_sync_source_version(db, &err); sbj *base = sbj_parse_cstr("{\"log\":{\"level\":\"info\"}}");
    sbj *state = sb_config_sync_get(db, "self", base, NULL, version, &err); REQUIRE(state); sbj_free(state);
    pthread_barrier_t barrier; pthread_barrier_init(&barrier, NULL, 2);
    sync_race left = {db, base, version, &barrier, false}, right = left; pthread_t a,b;
    REQUIRE(pthread_create(&a, NULL, race_save, &left) == 0); REQUIRE(pthread_create(&b, NULL, race_save, &right) == 0);
    pthread_join(a, NULL); pthread_join(b, NULL); pthread_barrier_destroy(&barrier); CHECK(left.saved != right.saved);
    REQUIRE(sb_database_execute(db, "UPDATE config_profiles SET name='Changed' WHERE id='default'", &err) == 0);
    CHECK(sb_config_sync_source_version(db, &err) > version);
    CHECK(sb_config_sync_get(db, "self", base, NULL, version, &err) == NULL); CHECK_EQ_INT(err.code, SB_ERR_CONFLICT);
    sbj_free(base); sb_test_server_stop(&t);
}

TEST(default_config_timestamp_cas_and_status_noop) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/config/default", NULL, NULL, NULL, &r);
    REQUIRE(r.status == 200); int64_t before = sbj_get_int(r.json, "base_version", 0); CHECK(before > 0);
    sbj *write = sbj_clone(r.json); sbj *profile = sbj_get(write, "profile");
    sbj *template = sbj_parse_cstr(sbj_get_str(profile, "template", "{}"));
    sbj_set(profile, "template", template);
    sbj_set_bool(sbj_get_or_object(sbj_get(profile, "template"), "log"), "disabled", true);
    char *body = sbj_dump(write, -1); sbj_free(write); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/config/default", body, NULL, NULL, &r);
    if (r.status != 200) fprintf(stderr, "default PUT status=%ld error=%s\n", r.status, sbj_get_str(r.json, "error", ""));
    REQUIRE(r.status == 200); CHECK(sbj_get_int(r.json, "base_version", 0) > before); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/config/default", body, NULL, NULL, &r);
    CHECK_EQ_INT(r.status, 409); sb_test_response_free(&r); free(body);
    sb_err err = {0}; sb_database *db = sb_store_database(t.store);
    int64_t current = sb_config_sync_source_version(db, &err);
    CHECK_EQ_INT(sb_store_touch_host(t.store, "self", &err), 0);
    CHECK_EQ_INT(sb_database_execute(db, "UPDATE hosts SET name=name,profile_id=profile_id,capabilities=capabilities WHERE id='self'", &err), 0);
    CHECK_EQ_INT(sb_database_execute(db, "UPDATE config_profiles SET name=name,template=template WHERE id='default'", &err), 0);
    CHECK_EQ_INT(sb_config_sync_source_version(db, &err), current);
    sb_test_server_stop(&t);
}

TEST(legacy_profile_migrates_without_losing_personalization) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_err err = {0};
    sb_config_profile profile, saved; sb_config_profile_init(&profile); sb_config_profile_init(&saved);
    REQUIRE(sb_store_find_profile(t.store, "default", &profile, &err) == 1);
    sb_str_set(&profile.id, "custom"); sb_str_set(&profile.name, "Custom"); profile.name_len = 6;
    sbj_set_str(sbj_get_or_object(profile.profile, "log"), "level", "debug");
    REQUIRE(sb_store_create_profile(t.store, &profile, &saved, &err) == 0);
    CHECK_EQ_INT(sb_database_execute(sb_store_database(t.store), "UPDATE hosts SET profile_id='custom' WHERE id='self'", &err), 0);
    sb_config_profile_free(&profile); sb_config_profile_free(&saved);
    sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/config/sing-box/full", NULL, NULL, NULL, &r);
    REQUIRE(r.status == 200); sbj *legacy = sbj_clone(r.json); sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK(sbj_equal(legacy, sbj_get(r.json, "config")));
    CHECK(sbj_get_int(r.json, "patch_version", 0) > 0);
    CHECK(!sbj_get_bool(r.json, "agent_settings_initialized", true));
    CHECK_STR(sbj_get_str(sbj_get(sbj_get(r.json, "patch"), "log"), "level", ""), "debug");
    CHECK_STR(sbj_get_str(sbj_get(sbj_get(r.json, "base"), "log"), "level", ""), "info");
    sbj_free(legacy); sb_test_response_free(&r); sb_test_server_stop(&t);
}

TEST(unchanged_config_poll_is_read_only_and_preserves_the_migrated_patch) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_err err = {0};
    sb_database *db = sb_store_database(t.store);
    int64_t version = sb_config_sync_source_version(db, &err);
    sbj *base = sbj_parse_cstr("{\"log\":{\"level\":\"info\"}}");
    sbj *legacy = sbj_parse_cstr("{\"extra\":null}");
    CHECK(!sb_config_sync_get(db, "self", base, legacy, version, &err));
    CHECK_EQ_INT(err.code, SB_ERR_CONFLICT);
    CHECK_EQ_INT(sb_config_sync_exists(db, "self", &err), 0);
    sbj_set_str(legacy, "extra", "custom");
    sbj *first = sb_config_sync_get(db, "self", base, legacy, version, &err); REQUIRE(first);
    CHECK(sbj_get_int(first, "patch_version", -1) > 0);
    CHECK(sbj_equal(sbj_get(first, "config"), legacy));
    REQUIRE(sb_database_execute(db, "PRAGMA query_only=ON", &err) == 0);
    sbj *again = sb_config_sync_get(db, "self", base, NULL, version, &err);
    REQUIRE(sb_database_execute(db, "PRAGMA query_only=OFF", &err) == 0);
    CHECK(sbj_equal(first, again));
    sbj_free(again); sbj_free(first); sbj_free(legacy); sbj_free(base); sb_test_server_stop(&t);
}

TEST(rendered_runtime_change_gets_a_new_timestamp_without_sql_change) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_err err = {0};
    sb_database *db = sb_store_database(t.store); int64_t version = sb_config_sync_source_version(db, &err);
    sbj *base = sbj_parse_cstr("{\"log\":{\"level\":\"info\"}}");
    sbj *state = sb_config_sync_get(db, "self", base, NULL, version, &err); REQUIRE(state);
    CHECK_EQ_INT(sbj_get_int(state, "base_version", 0), version); sbj_free(state);
    REQUIRE(sb_database_execute(db, "INSERT INTO hosts(id,name) VALUES('second','Second')", &err) == 0);
    sbj *second_base = sbj_parse_cstr("{\"log\":{\"level\":\"warn\"}}");
    state = sb_config_sync_get(db, "second", second_base, NULL, version, &err); REQUIRE(state);
    CHECK_EQ_INT(sbj_get_int(state, "base_version", 0), version); sbj_free(state);
    sbj_set_str(sbj_get(base, "log"), "level", "debug");
    state = sb_config_sync_get(db, "self", base, NULL, version, &err); REQUIRE(state);
    int64_t changed = sbj_get_int(state, "base_version", 0); CHECK(changed > version); sbj_free(state);
    state = sb_config_sync_get(db, "second", second_base, NULL, changed, &err); REQUIRE(state);
    CHECK_EQ_INT(sbj_get_int(state, "base_version", 0), changed); sbj_free(state); sbj_free(second_base);
    state = sb_config_sync_get(db, "self", base, NULL, changed, &err); REQUIRE(state);
    CHECK_EQ_INT(sbj_get_int(state, "base_version", 0), changed); sbj_free(state);
    sbj *empty = sbj_object();
    CHECK(sb_config_sync_put(db, "self", base, changed, version, 0, empty, empty, &err) == NULL);
    CHECK_EQ_INT(err.code, SB_ERR_CONFLICT);
    sbj_free(empty); sbj_free(base); sb_test_server_stop(&t);
}

TEST(full_shared_profile_does_not_bypass_assigned_node_scope) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_err err = {0};
    sb_config_profile p, saved; sb_config_profile_init(&p); sb_config_profile_init(&saved);
    REQUIRE(sb_store_find_profile(t.store, "default", &p, &err) == 1); p.mode = SB_PROFILE_FULL;
    REQUIRE(sb_store_update_profile(t.store, &p, &saved, &err) == 0);
    sb_config_profile_free(&p); sb_config_profile_free(&saved);
    sb_database *db = sb_store_database(t.store);
    REQUIRE(sb_database_execute(db, "INSERT INTO host_outbounds(host_id,node_id) VALUES('self','restricted-node')", &err) == 0);
    sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    CHECK_EQ_INT(r.status, 400); CHECK(!sbj_has(r.json, "base"));
    CHECK_EQ_INT(sb_config_sync_exists(db, "self", &err), 0);
    sb_test_response_free(&r); sb_test_server_stop(&t);
}

static const sbj *tailscale_endpoint(const sbj *config) {
    const sbj *endpoint;
    SBJ_ARR_FOREACH(sbj_get(config, "endpoints"), i, endpoint)
        if (sbj_string_is(sbj_get(endpoint, "type"), "tailscale")) return endpoint;
    return NULL;
}

TEST(empty_patch_tracks_tailscale_changes_and_rejects_stale_snapshots) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_err err = {0};
    sb_database *db = sb_store_database(t.store); sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200);
    int64_t before = sbj_get_int(r.json, "base_version", 0);
    sbj *old_base = sbj_clone(sbj_get(r.json, "base"));
    char *old_etag = sb_strdup(sbj_get_str(r.json, "etag", ""));
    CHECK(tailscale_endpoint(sbj_get(r.json, "config")) == NULL); sb_test_response_free(&r);

    sb_host host, saved; sb_host_init(&host); sb_host_init(&saved);
    REQUIRE(sb_store_find_host(t.store, "self", &host, &err) == 1);
    sbj_set_bool(host.tailscale, "enabled", true);
    sbj_set_str(host.tailscale, "auth_key", "tskey-auth-sync-first");
    REQUIRE(sb_store_update_host(t.store, &host, &saved, &err) == 0);
    int64_t enabled_version = sb_config_sync_source_version(db, &err);
    CHECK(enabled_version > before); /* Must advance before any render/GET. */
    sbj *empty = sbj_object();
    CHECK(sb_config_sync_put(db, "self", old_base, before, before, 0, empty, empty, &err) == NULL);
    CHECK_EQ_INT(err.code, SB_ERR_CONFLICT); sbj_free(old_base); sbj_free(empty);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK_EQ_INT(sbj_get_int(r.json, "base_version", 0), enabled_version);
    CHECK_EQ_INT(sbj_get_int(r.json, "patch_version", -1), 0); CHECK_EQ_INT(sbj_obj_len(sbj_get(r.json, "patch")), 0);
    CHECK(sbj_equal(sbj_get(r.json, "base"), sbj_get(r.json, "config")));
    CHECK_STR(sbj_get_str(tailscale_endpoint(sbj_get(r.json, "config")), "auth_key", ""), "tskey-auth-sync-first");
    CHECK(strcmp(old_etag, sbj_get_str(r.json, "etag", "")) != 0); free(old_etag);
    old_etag = sb_strdup(sbj_get_str(r.json, "etag", "")); sb_test_response_free(&r);

    REQUIRE(sb_store_update_host(t.store, &host, &saved, &err) == 0);
    CHECK_EQ_INT(sb_config_sync_source_version(db, &err), enabled_version);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK_EQ_INT(sbj_get_int(r.json, "base_version", 0), enabled_version);
    CHECK_STR(sbj_get_str(r.json, "etag", ""), old_etag); sb_test_response_free(&r);

    sbj_set_str(host.tailscale, "auth_key", "tskey-auth-sync-rotated");
    sbj_set(host.tailscale, "route_cidrs", sbj_parse_cstr("[\"192.168.87.0/24\"]"));
    REQUIRE(sb_store_update_host(t.store, &host, &saved, &err) == 0);
    int64_t rotated_version = sb_config_sync_source_version(db, &err); CHECK(rotated_version > enabled_version);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK_EQ_INT(sbj_get_int(r.json, "base_version", 0), rotated_version);
    CHECK_STR(sbj_get_str(tailscale_endpoint(sbj_get(r.json, "config")), "auth_key", ""), "tskey-auth-sync-rotated");
    CHECK(strcmp(old_etag, sbj_get_str(r.json, "etag", "")) != 0); free(old_etag);
    CHECK_EQ_INT(sbj_get_int(r.json, "patch_version", -1), 0); sb_test_response_free(&r);

    sbj_set_bool(host.tailscale, "enabled", false);
    REQUIRE(sb_store_update_host(t.store, &host, &saved, &err) == 0);
    int64_t disabled_version = sb_config_sync_source_version(db, &err); CHECK(disabled_version > rotated_version);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK_EQ_INT(sbj_get_int(r.json, "base_version", 0), disabled_version);
    CHECK(tailscale_endpoint(sbj_get(r.json, "config")) == NULL);
    sb_test_response_free(&r); sb_host_free(&host); sb_host_free(&saved); sb_test_server_stop(&t);
}

TEST(archived_hub_arrays_are_removed_from_device_patches) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_err err = {0};
    sb_database *db = sb_store_database(t.store);
    REQUIRE(sb_database_execute(db, "UPDATE hosts SET wg_address='10.59.32.8/32' WHERE id='self'", &err) == 0);
    sbj *base = sbj_parse_cstr("{\"endpoints\":[{\"type\":\"tailscale\",\"tag\":\"sb-easy-tailscale\"}],"
        "\"outbounds\":[{\"tag\":\"sb-easy-network\"}],\"route\":{\"rules\":[]}}");
    int64_t version = sb_config_sync_source_version(db, &err);
    sbj *state = sb_config_sync_get(db, "self", base, base, version, &err);
    REQUIRE(state); sbj_free(state);
    sbj *patch = sbj_parse_cstr("{\"endpoints\":[{\"type\":\"wireguard\",\"tag\":\"sb-easy-network group\","
        "\"address\":[\"10.59.32.8/32\"]}],\"route\":{\"rules\":["
        "{\"outbound\":\"sb-easy-network group\",\"ip_cidr\":[\"10.59.32.0/24\"]},"
        "{\"outbound\":\"sb-easy-network\",\"ip_cidr\":[\"10.22.0.0/16\"]}]}}");
    sbj *settings = sbj_object();
    state = sb_config_sync_put(db, "self", base, version, version, 0, patch, settings, &err);
    REQUIRE(state);
    CHECK(!sbj_has(sbj_get(state, "patch"), "endpoints"));
    const sbj *config = sbj_get(state, "config");
    CHECK(sbj_equal(sbj_get(config, "endpoints"), sbj_get(base, "endpoints")));
    const sbj *rules = sbj_get(sbj_get(config, "route"), "rules");
    CHECK_EQ_INT(sbj_arr_len(rules), 1);
    CHECK_STR(sbj_get_str(sbj_arr_at(rules, 0), "outbound", ""), "sb-easy-network");
    sbj_free(state); sbj_free(patch); sbj_free(settings); sbj_free(base); sb_test_server_stop(&t);
}

TEST(shared_default_keeps_tailscale_identity_per_device_without_wireguard_provision) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0); sb_err err = {0};
    sb_host host, created; sb_host_init(&host); sb_host_init(&created);
    sb_str_set(&host.name, "Mobile"); host.name_len = 6;
    sbj_set_str(host.capabilities, "platform", "android");
    sbj_set_bool(host.capabilities, "runs_singbox", true);
    sbj_set_bool(host.tailscale, "enabled", true);
    sbj_set_str(host.tailscale, "auth_key", "tskey-auth-mobile-only");
    REQUIRE(sb_store_create_host(t.store, &host, &created, &err) == 0);
    sb_test_response r = {0};
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, created.agent_token, NULL, &r);
    REQUIRE(r.status == 200);
    CHECK_STR(sbj_get_str(tailscale_endpoint(sbj_get(r.json, "base")), "auth_key", ""), "tskey-auth-mobile-only");
    CHECK(sbj_equal(sbj_get(r.json, "base"), sbj_get(r.json, "config")));
    sb_test_response_free(&r); sb_host_free(&host); sb_host_init(&host);
    REQUIRE(sb_store_find_host(t.store, created.id, &host, &err) == 1); CHECK(host.wg_address == NULL);
    sb_test_request_ex(&t, "GET", "/api/agent/config-state", NULL, "legacy-self-token", NULL, &r);
    REQUIRE(r.status == 200); CHECK(tailscale_endpoint(sbj_get(r.json, "base")) == NULL);
    sb_test_response_free(&r); sb_host_free(&host); sb_host_free(&created); sb_test_server_stop(&t);
}

TEST(config_history_admin_only_scope_metadata_and_recovery) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_database *db = sb_store_database(t.store); sb_err err = {0}; sb_test_response r = {0};
    const char *shared = "/api/config/default/history", *device = "/api/hosts/self/config-history";
    sb_test_request_ex(&t, "GET", "/api/config/default", NULL, NULL, NULL, &r);
    REQUIRE(r.status == 200);
    sbj *before = sbj_clone(sbj_get(r.json, "profile"));
    int64_t initial = sbj_get_int(r.json, "base_version", -1);
    sb_test_response_free(&r);

    REQUIRE(sb_database_execute(db,
        "UPDATE config_profiles SET name='New name' WHERE id='default';"
        "UPDATE config_profiles SET name=name WHERE id='default';"
        "UPDATE config_profiles SET name='Another profile' WHERE id='android-client';"
        "INSERT INTO hosts(id,name) VALUES ('other','Other');"
        "INSERT INTO device_config_sync(host_id) VALUES ('self'),('other');"
        "UPDATE device_config_sync SET patch_version=10,patch='{\"key\":\"private-setting\"}' WHERE host_id='self';"
        "UPDATE device_config_sync SET patch_version=11,agent_settings='{\"a\":true}' WHERE host_id='self';"
        "UPDATE device_config_sync SET patch_version=12,patch='{}',agent_settings='{}' WHERE host_id='self';"
        "UPDATE device_config_sync SET base_seen_version=2,patch=patch;"
        "UPDATE device_config_sync SET patch_version=13,agent_settings='{\"x\":1}' WHERE host_id='other';",
        &err) == 0);
    char *viewer = sb_test_token(&t, "ignored", "history-viewer", "viewer");
    char *operator = sb_test_token(&t, "ignored", "history-operator", "operator");
    REQUIRE(viewer && operator);
    const char *paths[] = {shared, device};
    for (size_t i = 0; i < 2; ++i) {
        const char *tokens[] = {"", "legacy-self-token", viewer, operator};
        for (size_t j = 0; j < 4; ++j) {
            sb_test_request_ex(&t, "GET", paths[i], NULL, tokens[j], NULL, &r);
            CHECK_EQ_INT(r.status, j < 2 ? 401 : 403);
            sb_test_response_free(&r);
        }
    }
    free(viewer); free(operator);
    sb_test_request_ex(&t, "GET", shared, NULL, NULL, NULL, &r);
    REQUIRE(r.status == 200); CHECK_STR(r.cache_control, "no-store");
    REQUIRE(sbj_arr_len(r.json) == 1);
    const sbj *item = sbj_arr_at(r.json, 0);
    CHECK_EQ_INT(sbj_obj_len(item), 3);
    CHECK_EQ_INT(sbj_get_int(item, "version", 0), initial);
    CHECK(sbj_get_int(item, "saved_at", 0) > 1000000000000LL);
    long long id = sbj_get_int(item, "id", -1);
    sb_test_response_free(&r);
    char *path = sb_asprintf("%s?id=%lld", shared, id);
    sb_test_request_ex(&t, "GET", path, NULL, NULL, NULL, &r); free(path);
    REQUIRE(r.status == 200); CHECK_STR(r.cache_control, "no-store");
    CHECK(sbj_equal(before, sbj_get(r.json, "profile"))); sbj_free(before);
    sb_test_response_free(&r);

    sb_test_request_ex(&t, "GET", device, NULL, NULL, NULL, &r);
    REQUIRE(r.status == 200); CHECK_STR(r.cache_control, "no-store");
    REQUIRE(sbj_arr_len(r.json) == 3); CHECK(!strstr(r.body, "private-setting"));
    CHECK_EQ_INT(sbj_get_int(sbj_arr_at(r.json, 2), "version", -1), 0);
    CHECK_EQ_INT(sbj_get_int(sbj_arr_at(r.json, 1), "version", -1), 10);
    CHECK_EQ_INT(sbj_get_int(sbj_arr_at(r.json, 0), "version", -1), 11);
    id = sbj_get_int(sbj_arr_at(r.json, 0), "id", -1);
    sb_test_response_free(&r);
    const char *other[] = {shared, "/api/hosts/other/config-history"};
    for (size_t i = 0; i < 2; ++i) {
        path = sb_asprintf("%s?id=%lld", other[i], id);
        sb_test_request_ex(&t, "GET", path, NULL, NULL, NULL, &r); free(path);
        CHECK_EQ_INT(r.status, 404); CHECK(!strstr(r.body, "private-setting")); sb_test_response_free(&r);
    }
    const char *bad[] = {"id=", "id=-1", "id=0", "id=1%00", "id=1&id=2", "id=99999999999999999999"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        path = sb_asprintf("%s?%s", device, bad[i]);
        sb_test_request_ex(&t, "GET", path, NULL, NULL, NULL, &r); free(path);
        CHECK_EQ_INT(r.status, 400); sb_test_response_free(&r);
    }
    path = sb_asprintf("%s?id=%lld", device, id);
    sb_test_request_ex(&t, "GET", path, NULL, NULL, NULL, &r); free(path);
    REQUIRE(r.status == 200); CHECK_STR(r.cache_control, "no-store");
    sbj *old = sbj_clone(r.json); CHECK(!sbj_has(old, "base") && !sbj_has(old, "config"));
    CHECK_STR(sbj_get_str(sbj_get(old, "patch"), "key", ""), "private-setting");
    CHECK(sbj_get_bool(sbj_get(old, "agent_settings"), "a", false)); sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", "/api/hosts/self/config-state", NULL, NULL, NULL, &r);
    REQUIRE(r.status == 200);
    sbj *write = request_body(r.json, "{}");
    sbj_set(write, "patch", sbj_clone(sbj_get(old, "patch")));
    sbj_set(write, "agent_settings", sbj_clone(sbj_get(old, "agent_settings")));
    sb_test_response_free(&r);
    char *body = sbj_dump(write, -1); sbj_free(write);
    sb_test_request_ex(&t, "PUT", "/api/hosts/self/config-state", body, NULL, NULL, &r);
    REQUIRE(r.status == 200); CHECK(sbj_get_int(r.json, "patch_version", 0) > 12);
    CHECK(sbj_equal(sbj_get(old, "patch"), sbj_get(r.json, "patch")));
    CHECK(sbj_equal(sbj_get(old, "agent_settings"), sbj_get(r.json, "agent_settings")));
    sbj_free(old); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", "/api/hosts/self/config-state", body, NULL, NULL, &r);
    CHECK_EQ_INT(r.status, 409); free(body); sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

TEST(config_history_retention_cascade_and_transaction_rollback) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_database *db = sb_store_database(t.store); sb_err err = {0};
    REQUIRE(sb_database_execute(db,
        "INSERT INTO hosts(id,name) VALUES('removed','Removed');"
        "INSERT INTO device_config_sync(host_id) VALUES('removed'),('self');"
        "UPDATE device_config_sync SET patch='{\"a\":1}' WHERE host_id='self';", &err) == 0);
    for (int i = 0; i < 23; ++i) {
        REQUIRE(sb_database_execute(db,
            "UPDATE config_profiles SET name=name||'!' WHERE id='default';"
            "UPDATE device_config_sync SET patch_version=patch_version+1,patch=json_object('v',patch_version+1)"
            " WHERE host_id='removed';", &err) == 0);
    }
    REQUIRE(sb_database_execute(db,
        "BEGIN; UPDATE device_config_sync SET patch='{}' WHERE host_id='removed'; ROLLBACK;", &err) == 0);
    sbj *rows = sb_store_config_history(t.store, "removed", 0, &err);
    REQUIRE(sbj_arr_len(rows) == 20);
    CHECK_EQ_INT(sbj_get_int(sbj_arr_at(rows, 0), "version", -1), 22);
    CHECK_EQ_INT(sbj_get_int(sbj_arr_at(rows, 19), "version", -1), 3);
    sbj_free(rows);
    REQUIRE(sb_store_delete_host(t.store, "removed", &err) == 0);
    rows = sb_store_config_history(t.store, "removed", 0, &err);
    CHECK(sbj_is_array(rows) && !sbj_arr_len(rows)); sbj_free(rows);
    rows = sb_store_config_history(t.store, "self", 0, &err);
    CHECK_EQ_INT(sbj_arr_len(rows), 1); sbj_free(rows);
    rows = sb_store_config_history(t.store, NULL, 0, &err);
    CHECK_EQ_INT(sbj_arr_len(rows), 20); sbj_free(rows);
    sb_test_server_stop(&t);
}

TEST(node_dns_patch_preview_and_invalid_change_rollback) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_database *db = sb_store_database(t.store);
    sb_err err = {0};
    int64_t version = sb_config_sync_source_version(db, &err);
    sbj *base = sbj_parse_cstr("{\"dns\":{\"servers\":[{\"type\":\"tcp\",\"tag\":\"special\",\"server\":\"192.0.2.1\"}]},"
        "\"outbounds\":[{\"type\":\"socks\",\"tag\":\"A\",\"server\":\"a.example.test\",\"domain_resolver\":\"special\"}]}");
    sbj *state = sb_config_sync_get(db, "self", base, NULL, version, &err);
    REQUIRE(state); sbj_free(state);
    sbj *broken = sbj_parse_cstr("{\"dns\":{\"servers\":[]}}"), *empty = sbj_object();
    CHECK(!sb_config_sync_put(db, "self", base, version, version, 0, broken, empty, &err));
    CHECK_CONTAINS(err.msg, "resolver not found");
    state = sb_config_sync_get(db, "self", base, NULL, version, &err);
    REQUIRE(state); CHECK(sbj_equal(sbj_get(state, "config"), base));
    CHECK_EQ_INT(sbj_get_int(state, "patch_version", -1), 0);
    sbj_free(state);
    sbj *old = sbj_parse_cstr("{\"outbounds\":[{\"type\":\"socks\",\"tag\":\"A\",\"server\":\"a.example.test\"}]}");
    state = sb_config_sync_put(db, "self", base, version, version, 0, old, empty, &err);
    REQUIRE(state);
    CHECK_EQ_INT(sbj_get_int(state, "node_dns_overridden_count", -1), 1);
    CHECK(sbj_equal(sbj_get(state, "patch"), old));
    sbj *merged = sb_config_merge_patch(base, old);
    CHECK(sbj_equal(sbj_get(state, "config"), merged));
    sbj_free(merged); sbj_free(state); sbj_free(old); sbj_free(empty); sbj_free(broken); sbj_free(base);
    sb_test_server_stop(&t);
}

static int import_dns_nodes(sb_store *store, bool with_policy, sb_err *err) {
    const char *yaml =
        "dns:\n  nameserver-policy:\n    '+.nodes.example.test': tcp://resolver.example.test:8053\n"
        "proxies:\n"
        " - {type: socks5, name: One, server: a.nodes.example.test, port: 1080}\n"
        " - {type: socks5, name: Two, server: b.nodes.example.test, port: 1080}\n"
        " - {type: http, name: Plain, server: plain.example.test, port: 8080}\n";
    if (!with_policy) yaml = strstr(yaml, "proxies:");
    sb_proxy_import parsed;
    if (sb_parse_subscription_report(yaml, strlen(yaml), &parsed, err)) return -1;
    sb_proxy_upsert_result result;
    sb_proxy_upsert_result_init(&result);
    int rc = sb_store_upsert_proxy_nodes(store, parsed.nodes.items, parsed.nodes.len, NULL, &result, err);
    sb_proxy_upsert_result_free(&result);
    sb_proxy_import_free(&parsed);
    return rc;
}

static const sbj *dns_list(const sbj *config) {
    return sbj_get(sbj_get(config, "dns"), "servers");
}

TEST(legacy_android_dns_patch_inherits_new_node_resolvers_without_rewriting_patch) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_err err = {0}; sb_test_response r = {0};
    sb_host host, phone; sb_host_init(&host); sb_host_init(&phone);
    sb_str_set(&host.name, "Phone"); host.name_len = strlen(host.name);
    sb_str_set(&host.profile_id, "android-client"); host.profile_id_len = strlen(host.profile_id);
    sbj_set_str(host.capabilities, "platform", "android");
    REQUIRE(sb_store_create_host(t.store, &host, &phone, &err) == 0);
    REQUIRE(import_dns_nodes(t.store, false, &err) == 0);
    const char *path = "/api/agent/config-state";
    sb_test_request_ex(&t, "GET", path, NULL, phone.agent_token, NULL, &r);
    REQUIRE(r.status == 200);
    sbj *patch = sbj_clone(sbj_get(r.json, "patch"));
    REQUIRE(sbj_arr_len(dns_list(patch)) > 0 && !sbj_has(patch, "outbounds"));
    int64_t revision = sbj_get_int(r.json, "patch_version", -1);
    char *etag = sb_strdup(r.etag);
    sb_test_response_free(&r);

    REQUIRE(import_dns_nodes(t.store, true, &err) == 0);
    sb_test_request_ex(&t, "GET", path, NULL, phone.agent_token, NULL, &r);
    REQUIRE(r.status == 200);
    CHECK(!sb_streq(etag, r.etag)); free(etag);
    CHECK(!sbj_has(r.json, "node_dns_warning"));
    CHECK(sbj_equal(patch, sbj_get(r.json, "patch")));
    CHECK_EQ_INT(sbj_get_int(r.json, "patch_version", -1), revision);
    const sbj *base = sbj_get(r.json, "base");
    sbj *config = sbj_clone(sbj_get(r.json, "config"));
    sbj *raw = sb_config_merge_patch(base, patch);
    CHECK(sbj_equal(dns_list(raw), dns_list(patch)));
    CHECK(sb_node_dns_validate_config(raw, &err) != 0);
    CHECK(sb_node_dns_validate_config(config, &err) == 0);
    CHECK(sbj_equal(sbj_get(config, "outbounds"), sbj_get(base, "outbounds")));
    size_t n = sbj_arr_len(dns_list(patch));
    REQUIRE(sbj_arr_len(dns_list(config)) == n + 1);
    const sbj *added = sbj_arr_at(dns_list(config), n);
    CHECK_STR(sbj_get_str(added, "server", ""), "resolver.example.test");
    const sbj *fallback = sbj_get(sbj_get(raw, "route"), "default_domain_resolver");
    CHECK(!sbj_equal(fallback, sbj_get(sbj_get(base, "route"), "default_domain_resolver")));
    CHECK(sbj_equal(sbj_get(added, "domain_resolver"), fallback));
    sbj_arr_push(sbj_get(sbj_get(raw, "dns"), "servers"), sbj_clone(added));
    CHECK(sbj_equal(raw, config)); sbj_free(raw);

    /* The phone can still upload preferences with the original patch.
     * Re-reading the state or downloading legacy config must agree. */
    sbj *write = request_body(r.json, "{}");
    sbj_set(write, "patch", sbj_clone(patch));
    sbj_set(sbj_get(write, "agent_settings"), "android_selectors", sbj_object());
    char *body = sbj_dump(write, -1); sbj_free(write); sb_test_response_free(&r);
    sb_test_request_ex(&t, "PUT", path, body, phone.agent_token, NULL, &r);
    free(body); REQUIRE(r.status == 200);
    CHECK(sbj_equal(config, sbj_get(r.json, "config")));
    CHECK(sbj_equal(patch, sbj_get(r.json, "patch")));
    etag = sb_strdup(r.etag); sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", path, NULL, phone.agent_token, NULL, &r);
    REQUIRE(r.status == 200); CHECK_STR(etag, r.etag); free(etag);
    CHECK(sbj_equal(patch, sbj_get(r.json, "patch")));
    CHECK(sbj_equal(config, sbj_get(r.json, "config"))); sb_test_response_free(&r);
    sb_test_request_ex(&t, "GET", "/api/agent/config", NULL, phone.agent_token, NULL, &r);
    REQUIRE(r.status == 200); CHECK(sbj_equal(config, r.json)); sb_test_response_free(&r);
    sbj_free(config); sbj_free(patch); sb_host_free(&phone);

    /* A new device migrating after the refresh has two complete profiles.
     * Distinct bootstrap tags result in a lossless whole-array override. */
    sb_str_set(&host.name, "Other phone"); host.name_len = strlen(host.name);
    sb_host_init(&phone);
    REQUIRE(sb_store_create_host(t.store, &host, &phone, &err) == 0);
    sb_test_request_ex(&t, "GET", path, NULL, phone.agent_token, NULL, &r);
    REQUIRE(r.status == 200);
    CHECK(sbj_has(sbj_get(r.json, "patch"), "outbounds"));
    CHECK(sbj_equal(dns_list(sbj_get(r.json, "patch")), dns_list(sbj_get(r.json, "config"))));
    CHECK(!sbj_has(r.json, "node_dns_warning"));
    sb_test_response_free(&r); sb_host_free(&host); sb_host_free(&phone); sb_test_server_stop(&t);
}

TEST(node_dns_patch_restores_only_reachable_chains_and_keeps_explicit_choices) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_database *db = sb_store_database(t.store);
    sb_err err = {0};
    int64_t version = sb_config_sync_source_version(db, &err);
    sbj *base = sbj_parse_cstr(
        "{\"route\":{\"default_domain_resolver\":\"base\"},\"dns\":{\"servers\":["
        "{\"tag\":\"base\",\"type\":\"udp\",\"server\":\"192.0.2.10\"},"
        "{\"tag\":\"sb-node-dns-abcdef0123456789-1\",\"type\":\"tcp\",\"server\":\"dns.example.test\","
        "\"domain_resolver\":{\"server\":\"sb-node-dns-abcdef0123456789-2\",\"disable_cache\":true}},"
        "{\"tag\":\"sb-node-dns-abcdef0123456789-2\",\"type\":\"tls\",\"server\":\"boot.example.test\","
        "\"domain_resolver\":\"base\"},"
        "{\"tag\":\"sb-node-dns-abcdef0123456789-3\",\"type\":\"tcp\",\"server\":\"192.0.2.3\"}]},"
        "\"outbounds\":[{\"server\":\"one.example.test\",\"tag\":\"one\","
        "\"domain_resolver\":{\"server\":\"sb-node-dns-abcdef0123456789-1\",\"strategy\":\"ipv4_only\"}}]}");
    sbj *state = sb_config_sync_get(db, "self", base, NULL, version, &err);
    REQUIRE(state); sbj_free(state);
    sbj *patch = sbj_parse_cstr(
        "{\"route\":{\"default_domain_resolver\":\"device\"},\"dns\":{\"servers\":["
        "{\"tag\":\"device\",\"type\":\"https\",\"server\":\"direct.example.test\",\"domain_resolver\":\"ip\"},"
        "{\"tag\":\"ip\",\"type\":\"tcp\",\"server\":\"2001:db8::1\"}]}}");
    sbj *empty = sbj_object();
    sbj *direct = sbj_arr_at(dns_list(patch), 0);
    /* A detour, missing edge, FakeIP or bootstrap loop must not be
     * accepted even when the node would otherwise use only that server. */
    sbj_set_str(direct, "detour", "one");
    CHECK(!sb_config_sync_put(db, "self", base, version, version, 0, patch, empty, &err));
    sbj_del(direct, "detour");
    sbj_set_str(direct, "domain_resolver", "missing");
    CHECK(!sb_config_sync_put(db, "self", base, version, version, 0, patch, empty, &err));
    sbj_set_str(direct, "domain_resolver", "device");
    CHECK(!sb_config_sync_put(db, "self", base, version, version, 0, patch, empty, &err));
    sbj_set_str(direct, "domain_resolver", "ip");
    sbj_set_str(direct, "type", "fakeip");
    CHECK(!sb_config_sync_put(db, "self", base, version, version, 0, patch, empty, &err));
    sbj_set_str(direct, "type", "https");
    sbj_set(patch, "outbounds", sbj_clone(sbj_get(base, "outbounds")));
    CHECK(!sb_config_sync_put(db, "self", base, version, version, 0, patch, empty, &err));
    sbj_del(patch, "outbounds");
    state = sb_config_sync_put(db, "self", base, version, version, 0, patch, empty, &err);
    REQUIRE(state);
    const sbj *servers = dns_list(sbj_get(state, "config"));
    REQUIRE(sbj_arr_len(servers) == 4);
    CHECK_STR(sbj_get_str(sbj_arr_at(servers, 2), "domain_resolver", ""), "device");
    CHECK(sbj_equal(sbj_arr_at(servers, 3), sbj_arr_at(dns_list(base), 1)));
    CHECK(sbj_equal(sbj_get(state, "patch"), patch));
    int64_t revision = sbj_get_int(state, "patch_version", -1); sbj_free(state);
    /* A manual DNS with a matching tag wins even if it differs from the
     * generated DNS. Do not append its former dependencies. */
    sbj_arr_push(sbj_get(sbj_get(patch, "dns"), "servers"), sbj_parse_cstr(
        "{\"tag\":\"sb-node-dns-abcdef0123456789-1\",\"type\":\"udp\",\"server\":\"192.0.2.55\"}"));
    state = sb_config_sync_put(db, "self", base, version, version, revision, patch, empty, &err);
    REQUIRE(state); CHECK(sbj_equal(dns_list(sbj_get(state, "config")), dns_list(patch)));
    sbj_free(state); sbj_free(patch); sbj_free(empty); sbj_free(base); sb_test_server_stop(&t);
}

TEST(node_dns_refresh_preserves_windows_explicit_outbound_patch_and_revision) {
    sb_test_server t; REQUIRE(sb_test_server_start(&t) == 0);
    sb_err err = {0}; sb_test_response r = {0};
    sb_host host, pc; sb_host_init(&host); sb_host_init(&pc);
    sb_str_set(&host.name, "PC"); host.name_len = strlen(host.name);
    sbj_set_str(host.capabilities, "platform", "windows");
    REQUIRE(sb_store_create_host(t.store, &host, &pc, &err) == 0);
    REQUIRE(import_dns_nodes(t.store, false, &err) == 0);
    const char *path = "/api/agent/config-state";
    sb_test_request_ex(&t, "GET", path, NULL, pc.agent_token, NULL, &r);
    REQUIRE(r.status == 200);
    sbj *write = request_body(r.json, "{}");
    sbj *patch = sbj_get(write, "patch");
    const sbj *base = sbj_get(r.json, "base");
    sbj *outbounds = sbj_clone(sbj_get(base, "outbounds"));
    sbj *servers = sbj_clone(dns_list(base));
    sbj_arr_push(servers, sbj_parse_cstr("{\"type\":\"tcp\",\"tag\":\"manual\",\"server\":\"192.0.2.21\"}"));
    sbj_set(sbj_get_or_object(patch, "dns"), "servers", servers);
    sbj_set(patch, "outbounds", outbounds);
    for (size_t i = 1; i <= 2; ++i) sbj_set_str(sbj_arr_at(outbounds, i), "domain_resolver", "manual");
    sb_test_response_free(&r);
    char *body = sbj_dump(write, -1);
    sb_test_request_ex(&t, "PUT", path, body, pc.agent_token, NULL, &r);
    free(body); REQUIRE(r.status == 200);
    sbj *before = sbj_clone(r.json); sb_test_response_free(&r);
    REQUIRE(import_dns_nodes(t.store, true, &err) == 0);
    sb_test_request_ex(&t, "GET", path, NULL, pc.agent_token, NULL, &r);
    REQUIRE(r.status == 200);
    CHECK(!sbj_equal(sbj_get(before, "base"), sbj_get(r.json, "base")));
    CHECK(sbj_equal(patch, sbj_get(r.json, "patch")));
    const char *keys[] = {"config", "agent_settings", "patch_version", "etag", "profile_id", "profile_name", "rule_source"};
    for (size_t i = 0; i < sizeof keys / sizeof *keys; ++i)
        CHECK(sbj_equal(sbj_get(before, keys[i]), sbj_get(r.json, keys[i])));
    sbj_free(write); sbj_free(before); sb_test_response_free(&r);
    sb_host_free(&host); sb_host_free(&pc); sb_test_server_stop(&t);
}
