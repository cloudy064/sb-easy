#include "test_support.h"
#include "../service/preferences.h"
#include "../service/independent.h"
#include "../service/routing.h"

int main(int argc, char **argv) {
    CHECK(argc == 2);
    FILE *file = fopen(argv[1], "rb");
    CHECK(file);
    char buffer[8192];
    size_t n = fread(buffer, 1, sizeof buffer - 1, file);
    CHECK(!ferror(file) && feof(file));
    fclose(file);
    buffer[n] = 0;
    sbj *vector = sbj_parse_cstr(buffer);
    CHECK(vector);
    sbw_error error = {0};
    const char *password = sbj_get_str(vector, "passphrase", "");
    sbj *fixture = sbw_preferences_decrypt(sbj_get(vector, "envelope"), password, &error);
    CHECK(fixture && sbj_equal(fixture, sbj_get(vector, "payload")));
    sbj *base = sbw_independent_identity();
    sbj_set_str(base, "agent_token", "PRIVATE_DEVICE_TOKEN");
    sbj *merged = sbw_preferences_merge(base, fixture, &error);
    CHECK(merged && sbj_string_is(sbj_get(merged, "agent_token"), "PRIVATE_DEVICE_TOKEN"));
    const sbj *prefs = sbj_get(fixture, "preferences");
    const sbj *default_choice = sbj_get(sbj_get(merged, "windows_routing"), "default");
    CHECK(sbj_equal(sbj_get(default_choice, "node"), sbj_get(prefs, "default_node")));
    sbj *group = sbj_arr_at(sbj_get(merged, "windows_local_groups"), 0);
    CHECK(group && !sbj_arr_len(sbj_get(group, "processes")));
    sbj_arr_push(sbj_get(group, "processes"), sbj_str("private.exe"));
    sbj *exported = sbw_preferences_portable(merged, true, &error);
    CHECK(exported && sbj_equal(exported, fixture)); /* app rules, tokens and scheduling state never travel */
    sbj *envelope = sbw_preferences_encrypt(exported, password, &error);
    sbj *roundtrip = sbw_preferences_decrypt(envelope, password, &error);
    CHECK(envelope && roundtrip && sbj_equal(roundtrip, fixture));
    sbj_free(roundtrip); sbj_free(envelope); sbj_free(vector);
    sbj *only_subs = sbw_preferences_portable(merged, false, &error);
    CHECK(only_subs && !sbj_arr_len(sbj_get(sbj_get(only_subs, "preferences"), "groups")));
    CHECK(sbj_string_is(sbj_get(sbj_get(only_subs, "preferences"), "default_node"), ""));
    sbj *source = sbw_independent_snapshot(merged, &error);
    CHECK(source);
    sbj *effective = sbw_routing_apply(source, merged, false, &error);
    CHECK(effective);
    sbj_free(effective); sbj_free(source);
    CHECK(!sbw_preferences_merge(merged, fixture, &error) && !strcmp(error.code, "PORTABLE_CONFLICT"));
    CHECK(sbj_arr_len(sbj_get(merged, "local_subscriptions")) == 1);
    sbj *malicious = sbj_clone(fixture);
    sbj *row = sbj_arr_at(sbj_get(sbj_get(malicious, "preferences"), "groups"), 0);
    sbj_set(row, "processes", sbj_array());
    CHECK(!sbw_preferences_merge(base, malicious, &error));
    sbj_del(row, "processes");
    sbj_set_str(row, "node", "direct");
    CHECK(!sbw_preferences_merge(base, malicious, &error));
    sbj_free(malicious);
    malicious = sbj_clone(fixture);
    row = sbj_arr_at(sbj_get(sbj_get(malicious, "preferences"), "local_subscriptions"), 0);
    sbj_set_str(row, "url", "http://sub.test");
    CHECK(!sbw_preferences_merge(base, malicious, &error));
    sbj_free(malicious);
    sbj_set(base, "windows_local_groups", sbj_clone(sbj_get(merged, "windows_local_groups")));
    CHECK(!sbw_preferences_merge(base, fixture, &error));
    sbj *appended = sbw_preferences_merge(base, only_subs, &error);
    CHECK(appended && sbj_equal(sbj_get(base, "windows_local_groups"), sbj_get(appended, "windows_local_groups")));
    sbj_free(appended);
    sbj_set_str(base, "mode", "managed");
    CHECK(!sbw_preferences_merge(base, fixture, &error) && !strcmp(error.code, "PORTABLE_MODE"));
    sbj_free(only_subs); sbj_free(exported); sbj_free(merged); sbj_free(base); sbj_free(fixture);
    puts("Portable transfer: shared fixture, round trip, routing, device isolation and conflicts passed.");
    return 0;
}
