#include "test_support.h"
#include "../service/preferences_sync.h"
#include "../service/independent.h"

typedef struct fixture {
    sbw_preferences_sync sync;
    sbw_preferences_cloud *cloud;
    sbj *session, *envelope, *identity;
    const char *password;
    int64_t revision;
    unsigned writes;
    bool expired, offline, race, require_review;
} fixture;

static int panel(void *context, const char *server, bool allow_http, const char *method, const char *path, const char *token,
    const char *cookie, const char *match, const sbj *body, HANDLE cancel, DWORD *status, sbj **response,
    char **flow_cookie, sbw_error *error) {
    (void)cancel; (void)cookie; (void)flow_cookie;
    fixture *f = context;
    CHECK(!allow_http && !strcmp(server, "https://panel.test"));
    if (f->offline) return sbw_fail(error, "NETWORK_ERROR", "Offline");
    *status = 200;
    *response = sbj_object();
    if (!strcmp(path, "/api/auth/login")) {
        sbj_set_str(*response, "token", "PRIVATE_TOKEN");
        sbj_set_str(*response, "username", "user");
        return 0;
    }
    CHECK(token && !strcmp(token, "PRIVATE_TOKEN"));
    if (f->expired) { *status = 401; return 0; }
    if (!strcmp(path, "/api/auth/preferences/windows-personal")) {
        CHECK(!strcmp(method, "GET"));
        *status = 404;
        return 0;
    }
    CHECK(!strcmp(path, "/api/auth/preferences/portable-personal-v1"));
    if (!strcmp(method, "PUT")) {
        char expected[32];
        sprintf_s(expected, sizeof expected, "\"%lld\"", (long long)f->revision);
        CHECK(match && !strcmp(match, expected) && sbw_preferences_envelope_valid(body));
        if (f->race) { *status = 409; return 0; }
        sbj_free(f->envelope);
        f->envelope = sbj_clone(body);
        ++f->writes;
        ++f->revision;
    } else {
        CHECK(!strcmp(method, "GET") && !body && !match);
        if (!f->revision) { *status = 404; return 0; }
    }
    sbj_set_int(*response, "revision", f->revision);
    sbj_set_int(*response, "updated_at", 1780000000);
    sbj_set_bool(*response, "deleted", !f->envelope);
    sbj_set(*response, "envelope", f->envelope ? sbj_clone(f->envelope) : sbj_null());
    return 0;
}

static void step(fixture *f, const char *action, const char *expected) {
    sbj *params = sbj_object(), *apply = NULL;
    sbw_error error = {0};
    sbj_set(params, "session_id", sbj_clone(f->session));
    if (!strcmp(action, "send") || !strcmp(action, "receive")) {
        sbj_set_str(params, "action", "start");
        sbj_set_str(params, "direction", action);
        if (!strcmp(action, "send")) sbj_set_bool(params, "groups", true);
        else sbj_set_bool(params, "auto_add", !f->require_review);
        sbj_set_str(params, "password", f->password);
    } else {
        sbj_set_str(params, "action", action);
        if (!strcmp(action, "confirm")) sbj_set_int(params, "revision", f->sync.revision);
    }
    sbj *result = sbw_preferences_sync_call(&f->sync, f->cloud, f->identity, params, NULL, &apply, &error);
    const char *actual = result ? sbj_get_str(result, "state", "") : error.code;
    if (strcmp(actual, expected)) fprintf(stderr, "action %s expected %s, got %s\n", action, expected, actual);
    CHECK(!strcmp(actual, expected));
    CHECK(!!apply == !strcmp(actual, "applied"));
    if (apply) { sbj_free(f->identity); f->identity = apply; }
    if (result) {
        char *text = sbj_dump(result, -1);
        CHECK(!strstr(text, "PRIVATE_") && !strstr(text, "sub.test") && !strstr(text, f->password));
        free(text);
    } else CHECK(!f->sync.password && !f->sync.digest);
    sbj_free(params); sbj_free(result);
}
static void publish(fixture *f, const sbj *payload) {
    sbw_error error = {0};
    sbj_free(f->envelope);
    f->envelope = payload ? sbw_preferences_encrypt(payload, f->password, &error) : NULL;
    CHECK(!payload || f->envelope);
    ++f->revision;
}
static void append_subscription(sbj *payload, const char *id) {
    sbj *subs = sbj_get(sbj_get(payload, "preferences"), "local_subscriptions");
    sbj *added = sbj_clone(sbj_arr_at(subs, 0));
    sbj_set_str(added, "id", id);
    sbj_set_str(added, "name", id);
    sbj_set_str(added, "url", "");
    sbj_set_int(added, "refresh_interval_minutes", 0);
    sbj_arr_push(subs, added);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    FILE *file = fopen(argv[1], "rb");
    CHECK(file);
    char raw[8192];
    size_t n = fread(raw, 1, sizeof raw - 1, file);
    fclose(file); raw[n] = 0;
    sbj *vector = sbj_parse_cstr(raw), *payload = sbj_get(vector, "payload");
    CHECK(payload);
    fixture f = {0};
    sbw_error error = {0};
    f.password = sbj_get_str(vector, "passphrase", "");
    f.cloud = sbw_preferences_cloud_new(panel, &f);
    sbj *login = sbj_object();
    sbj_set_str(login, "server", "https://panel.test");
    sbj_set_str(login, "username", "user");
    sbj_set_str(login, "password", "PRIVATE_PASSWORD");
    sbj *account = sbw_preferences_cloud_call(f.cloud, "login", login, NULL, &error);
    CHECK(account);
    f.session = sbj_clone(sbj_get(account, "session_id"));
    sbj *manual = sbj_object();
    sbj_set(manual, "session_id", sbj_clone(f.session));
    sbj *windows = sbw_preferences_cloud_call(f.cloud, "get", manual, NULL, &error);
    CHECK(windows && sbj_get_int(windows, "revision", -1) == 0);
    sbj_free(windows); sbj_free(manual); sbj_free(login); sbj_free(account);

    f.identity = sbw_independent_identity();
    sbj_set_str(f.identity, "agent_token", "PRIVATE_DEVICE");
    step(&f, "receive", "waiting");
    f.envelope = sbj_clone(sbj_get(vector, "envelope")); ++f.revision;
    step(&f, "poll", "preview");
    CHECK(!sbj_arr_len(sbj_get(f.identity, "local_subscriptions")));
    step(&f, "confirm", "applied");
    CHECK(sbj_string_is(sbj_get(f.identity, "agent_token"), "PRIVATE_DEVICE"));
    sbj *group = sbj_arr_at(sbj_get(f.identity, "windows_local_groups"), 0);
    sbj_arr_push(sbj_get(group, "processes"), sbj_str("PRIVATE_LOCAL.exe"));
    sbj *first = sbj_arr_at(sbj_get(f.identity, "local_subscriptions"), 0);
    sbj_set_int(first, "next_refresh_at", 777);
    step(&f, "poll", "current");
    publish(&f, payload);
    step(&f, "poll", "current");
    sbj *same_platform = sbw_preferences_payload(f.identity, &error);
    CHECK(!sbw_preferences_merge_sync(f.identity, same_platform, &error) && !strcmp(error.code, "ARCHIVE_PLATFORM"));
    sbj_free(same_platform);
    CHECK(!sbw_preferences_merge(f.identity, payload, &error)); /* file import still rejects duplicates */
    append_subscription(payload, "22222222-2222-2222-2222-222222222222");
    publish(&f, payload);
    step(&f, "poll", "applied");
    CHECK(sbj_arr_len(sbj_get(f.identity, "local_subscriptions")) == 2);
    first = sbj_arr_at(sbj_get(f.identity, "local_subscriptions"), 0);
    CHECK(sbj_get_int(first, "next_refresh_at", 0) == 777);
    CHECK(sbj_arr_len(sbj_get(sbj_arr_at(sbj_get(f.identity, "windows_local_groups"), 0), "processes")) == 1);
    /* Even with automatic additions authorized, new domain rules require
     * their own confirmation, and local changes invalidate that confirmation. */
    sbj *rules = sbj_clone(payload);
    sbj *groups = sbj_get(sbj_get(rules, "preferences"), "groups");
    sbj *added = sbj_clone(sbj_arr_at(groups, 0)), *domains = sbj_array();
    sbj_arr_push(domains, sbj_str("another.test"));
    sbj_set_str(added, "id", "custom-another");
    sbj_set_str(added, "label", "Another");
    sbj_set(added, "domains", domains);
    sbj_arr_push(groups, added);
    publish(&f, rules);
    sbj_free(rules);
    step(&f, "poll", "preview");
    sbj_set_int(first, "next_refresh_at", 779);
    step(&f, "confirm", "PREFERENCES_LOCAL_CONFLICT");
    CHECK(sbj_arr_len(sbj_get(f.identity, "windows_local_groups")) == 1);
    publish(&f, payload);
    step(&f, "receive", "current");
    sbj_set_str(first, "name", "Different");
    publish(&f, payload);
    step(&f, "poll", "PORTABLE_CONFLICT");
    CHECK(!f.writes);
    step(&f, "send", "overwrite");
    CHECK(!f.writes);
    sbj_set_str(first, "name", "Changed locally");
    step(&f, "confirm", "PREFERENCES_LOCAL_CONFLICT");
    step(&f, "send", "overwrite");
    step(&f, "confirm", "sent");
    step(&f, "poll", "current");
    step(&f, "stop", "stopped");
    CHECK(!f.sync.password && !f.sync.digest && !f.sync.envelope_digest);
    step(&f, "send", "current");
    sbj_set_int(first, "next_refresh_at", 888);
    step(&f, "poll", "current");
    CHECK(f.writes == 1);
    sbj_set_str(first, "name", "New name");
    step(&f, "poll", "sent");
    CHECK(f.writes == 2);
    f.race = true;
    sbj_set_str(first, "name", "Attempt");
    step(&f, "poll", "PREFERENCES_CONFLICT");
    f.race = false;
    windows = sbw_preferences_cloud_status(f.cloud);
    CHECK(sbj_get_bool(windows, "revision_known", false) && sbj_get_int(windows, "revision", -1) == 0);
    sbj_free(windows);
    step(&f, "send", "overwrite");
    publish(&f, NULL);
    step(&f, "confirm", "PREFERENCES_CONFLICT");
    CHECK(f.writes == 2);
    step(&f, "send", "overwrite");
    step(&f, "confirm", "sent");
    sbw_preferences_sync_expire(&f.sync, UINT64_MAX);
    CHECK(!f.sync.password);
    step(&f, "poll", "PREFERENCES_PREVIEW_EXPIRED");
    f.password = "incorrect-secret";
    step(&f, "send", "ARCHIVE_DECRYPT_FAILED");
    f.password = sbj_get_str(vector, "passphrase", "");
    append_subscription(payload, "33333333-3333-3333-3333-333333333333");
    sbj_set_str(first, "name", "Shared");
    publish(&f, payload);
    step(&f, "receive", "preview");
    publish(&f, NULL);
    step(&f, "confirm", "PREFERENCES_CONFLICT");
    CHECK(sbj_arr_len(sbj_get(f.identity, "local_subscriptions")) == 2);
    f.require_review = true;
    publish(&f, payload);
    step(&f, "receive", "preview");
    step(&f, "confirm", "applied");
    append_subscription(payload, "44444444-4444-4444-4444-444444444444");
    publish(&f, payload);
    step(&f, "poll", "preview");
    CHECK(sbj_arr_len(sbj_get(f.identity, "local_subscriptions")) == 3);
    step(&f, "stop", "stopped");
    /* A fresh slot uses If-Match 0, then waits for actual source changes. */
    f.revision = 0;
    sbj_free(f.envelope); f.envelope = NULL;
    step(&f, "send", "sent");
    step(&f, "poll", "current");
    publish(&f, NULL);
    step(&f, "poll", "PREFERENCES_CONFLICT");
    f.offline = true;
    step(&f, "receive", "NETWORK_ERROR");
    f.offline = false; f.expired = true;
    step(&f, "send", "PREFERENCES_AUTH_REQUIRED");
    CHECK(!sbw_preferences_cloud_connected(f.cloud) && f.writes == 4);
    sbw_preferences_sync_stop(&f.sync);
    sbw_preferences_cloud_free(f.cloud);
    sbj_free(f.session); sbj_free(f.envelope); sbj_free(f.identity); sbj_free(vector);
    puts("Portable sync: isolated slots, review, append, plaintext deduplication, conflicts and cleanup passed.");
    return 0;
}
