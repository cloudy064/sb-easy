/* Contract tests for the configuration center administration routes. */
#include "test.h"
#include "http_test_support.h"

#include <ctype.h>

#define ADMIN NULL /* default admin bearer token */
#define NO_AUTH "" /* no Authorization header */


/* Releases the previous response held in *r and performs a new request.
 * token: ADMIN (NULL), NO_AUTH ("") or an explicit bearer token. */
static void call_h(sb_test_server *t, sb_test_response *r, const char *method, const char *path,
                   const char *body, const char *token, const char *const *headers) {
    sb_test_response_free(r);
    sb_test_request_ex(t, method, path, body, token, headers, r);
}

static void call(sb_test_server *t, sb_test_response *r, const char *method, const char *path,
                 const char *body, const char *token) {
    call_h(t, r, method, path, body, token, NULL);
}

static const char *error_of(const sb_test_response *r) { return sbj_get_str(r->json, "error", NULL); }
static const char *str_of(const sbj *object, const char *key) { return sbj_get_str(object, key, NULL); }

#define CHECK_ERROR(resp, code, message)                                                   \
    do {                                                                                   \
        CHECK_EQ_INT((resp).status, (code));                                               \
        CHECK_STR(error_of(&(resp)), (message));                                           \
    } while (0)

#define CHECK_SUCCESS(resp)                                                                \
    do {                                                                                   \
        CHECK_EQ_INT((resp).status, 200);                                                  \
        CHECK(sbj_get_bool((resp).json, "success", false));                                \
    } while (0)

/* "YYYY-MM-DDTHH:MM:SSZ" */
static bool is_utc_timestamp(const char *s) {
    static const char pattern[] = "dddd-dd-ddTdd:dd:ddZ";
    if (!s || strlen(s) != sizeof pattern - 1) return false;
    for (size_t i = 0; pattern[i]; ++i) {
        if (pattern[i] == 'd' ? !isdigit((unsigned char)s[i]) : s[i] != pattern[i]) return false;
    }
    return true;
}


/* Store fixtures ---------------------------------------------------------- */

static char *store_node(sb_test_server *t, const char *tag, const char *type, bool enabled, const char *config) {
    sb_proxy_record node, created;
    sb_proxy_record_init(&node);
    sb_proxy_record_init(&created);
    sb_str_set(&node.tag, tag);
    node.tag_len = strlen(node.tag);
    sb_str_set(&node.node_type, type);
    node.node_type_len = strlen(node.node_type);
    node.enabled = enabled;
    sb_str_set(&node.server, "proxy.example.com");
    node.server_len = strlen(node.server);
    node.server_port = 443;
    sbj_free(node.protocol_config);
    node.protocol_config = sbj_parse_cstr(config);
    sb_err err = {0};
    char *id = NULL;
    if (sb_store_create_proxy_node(t->store, &node, &created, &err) == 0) id = sb_strdup(created.id);
    else fprintf(stderr, "store node failed: %s\n", err.msg);
    sb_proxy_record_free(&node);
    sb_proxy_record_free(&created);
    return id;
}

static char *admin_id(sb_test_server *t) {
    sb_user_account admin;
    sb_user_account_init(&admin);
    sb_err err = {0};
    char *id = sb_store_find_user_by_username(t->store, "admin", &admin, &err) == 1 ? sb_strdup(admin.id) : NULL;
    sb_user_account_free(&admin);
    return id;
}

/* ======================================================================
 * /api/health, /api/system/...
 * ====================================================================== */

TEST(health_and_protected_system_routes) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);

    /* "health endpoint should identify the C++ service" -> the C service. */
    call(&t, &r, "GET", "/api/health", NULL, NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "service"), "sb-easy-c");
    CHECK_STR(str_of(r.json, "status"), "ok");
    CHECK_EQ_INT(sbj_obj_len(r.json), 2);
    CHECK(r.content_type && sb_starts_with(r.content_type, "application/json"));

    /* CORS on the health route (policy "https://allowed.example"). */
    const char *const allowed[] = {"Origin: https://allowed.example", NULL};
    call_h(&t, &r, "GET", "/api/health", NULL, ADMIN, allowed);
    CHECK_STR(r.allow_origin, "https://allowed.example");
    const char *const rejected[] = {"Origin: https://rejected.example", NULL};
    call_h(&t, &r, "GET", "/api/health", NULL, ADMIN, rejected);
    CHECK(r.allow_origin == NULL);

    /* Global counts require an administrator; health remains public. */
    call(&t, &r, "GET", "/api/system/status", NULL, NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid or expired token");
    call(&t, &r, "GET", "/api/system/status", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "status"), "running");
    CHECK_STR(str_of(r.json, "version"), SB_EASY_VERSION);
    CHECK(!sbj_has(r.json, "wireguard"));
    CHECK_EQ_INT(sbj_get_int(sbj_get(r.json, "sing_box"), "node_count", -1), 0);
    CHECK_EQ_INT(sbj_get_int(sbj_get(r.json, "subscriptions"), "count", -1), 0);
    CHECK_EQ_INT(sbj_obj_len(r.json), 4);

    /* Administrative APIs reject requests without a JWT. */
    call(&t, &r, "GET", "/api/users", NULL, NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid or expired token");
    call(&t, &r, "GET", "/api/system/logs", NULL, NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid or expired token");
    call(&t, &r, "POST", "/api/system/migrate/wg-easy", NULL, NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid or expired token");

    /* The retired migration route cannot change old peer records. */
    call(&t, &r, "POST", "/api/system/migrate/wg-easy", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 404);

    /* "system logs must expose the bounded server log buffer" */
    call(&t, &r, "GET", "/api/system/logs", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    const sbj *lines = sbj_get(r.json, "lines");
    CHECK(sbj_is_array(lines));
    CHECK(sbj_arr_len(lines) > 0);
    const sbj *line;
    SBJ_ARR_FOREACH(lines, i, line) CHECK(sbj_is_string(line) && line->v.str.len > 0);

    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

TEST(dashboard_reports_counts_and_bounded_public_previews) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);
    call(&t, &r, "GET", "/api/system/dashboard", NULL, NO_AUTH);
    CHECK_EQ_INT(r.status, 401);
    call(&t, &r, "GET", "/api/system/dashboard", NULL, ADMIN);
    REQUIRE(r.status == 200);
    CHECK_STR(str_of(r.json, "version"), SB_EASY_VERSION);
    CHECK_EQ_INT(sbj_get_int(r.json, "node_count", -1), 0);
    CHECK_EQ_INT(sbj_get_int(r.json, "protocol_count", -1), 0);
    CHECK_EQ_INT(sbj_get_int(r.json, "subscription_count", -1), 0);
    CHECK_EQ_INT(sbj_get_int(r.json, "enabled_subscription_count", -1), 0);
    CHECK(sbj_is_array(sbj_get(r.json, "fastest_nodes")));
    CHECK_EQ_INT(sbj_arr_len(sbj_get(r.json, "fastest_nodes")), 0);

    CHECK_EQ_INT(sbj_get_int(r.json, "device_count", -1), 1);
    CHECK_EQ_INT(sbj_get_int(r.json, "online_device_count", -1), 1);
    sb_err err = {0};
    REQUIRE(sb_database_execute(sb_store_database(t.store),
        "WITH RECURSIVE ids(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM ids WHERE i<10) "
        "INSERT INTO hosts(id,name,agent_token,capabilities,last_seen) SELECT 'h'||i,'Host '||i,"
        "'private-'||i,'{\"platform\":\"android\",\"install_id\":\"private-device\"}',"
        "datetime('now','-'||(i*20)||' seconds') FROM ids;"
        "INSERT INTO subscriptions (id,name,url,enabled) VALUES "
        "('s1','one','private-url-1',1),('s2','two','private-url-2',0);"
        "WITH sample(id,tag,type,latency) AS (VALUES "
        "('a','a','socks',12),('b','b','http',12),('c','c','http',12),"
        "('d','d'||char(0)||'tag','http',0),('e','e','socks',10.5),"
        "('f','f','socks',18),('g','g','socks',60),('h','h','socks',17),"
        "('i','i','socks',19),('j','j','trojan',NULL)) "
        "INSERT INTO proxy_nodes(id,tag,node_type,enabled,server,server_port,fingerprint,latency) "
        "SELECT id,tag,type,id<>'a','private-server',80,id,latency FROM sample", &err) == 0);
    call(&t, &r, "GET", "/api/system/dashboard", NULL, ADMIN);
    REQUIRE(r.status == 200);
    CHECK_EQ_INT(sbj_obj_len(r.json), 10);
    CHECK_EQ_INT(sbj_get_int(r.json, "node_count", -1), 10);
    CHECK_EQ_INT(sbj_get_int(r.json, "protocol_count", -1), 3);
    CHECK_EQ_INT(sbj_get_int(r.json, "subscription_count", -1), 2);
    CHECK_EQ_INT(sbj_get_int(r.json, "enabled_subscription_count", -1), 1);
    CHECK(!strstr(r.body, "private-"));
    const sbj *nodes = sbj_get(r.json, "fastest_nodes");
    const char *ids[] = {"d", "e", "b", "c", "a", "h", "f", "i"};
    REQUIRE(sbj_arr_len(nodes) == 8);
    for (size_t i = 0; i < 8; ++i) {
        const sbj *node = sbj_arr_at(nodes, i);
        CHECK_EQ_INT(sbj_obj_len(node), 4);
        CHECK_STR(str_of(node, "id"), ids[i]);
        CHECK(sbj_has(node, "tag") && sbj_has(node, "node_type") && sbj_has(node, "latency"));
    }
    CHECK(sbj_get_double(sbj_arr_at(nodes, 1), "latency", -1) == 10.5);
    const sbj *tag = sbj_get(sbj_arr_at(nodes, 0), "tag");
    CHECK(sbj_is_string(tag) && tag->v.str.len == 5 && memcmp(tag->v.str.ptr, "d\0tag", 5) == 0);
    REQUIRE(sb_database_execute(sb_store_database(t.store),
        "UPDATE proxy_nodes SET latency=200 WHERE id='g';"
        "UPDATE proxy_nodes SET latency=500 WHERE id='i';"
        "UPDATE proxy_nodes SET last_latency_test=datetime('now') WHERE id='j';", &err) == 0);
    call(&t, &r, "GET", "/api/system/dashboard", NULL, ADMIN);
    REQUIRE(r.status == 200);
    CHECK_EQ_INT(sbj_get_int(r.json, "device_count", -1), 11);
    CHECK_EQ_INT(sbj_get_int(r.json, "online_device_count", -1), 3);
    const sbj *devices = sbj_get(r.json, "recent_devices");
    REQUIRE(sbj_arr_len(devices) == 8);
    CHECK_STR(str_of(sbj_arr_at(devices, 0), "platform"), "android");
    CHECK_STR(str_of(sbj_arr_at(devices, 7), "id"), "h8");
    CHECK(sbj_get_bool(sbj_arr_at(devices, 1), "online", false));
    CHECK(!sbj_get_bool(sbj_arr_at(devices, 2), "online", true));
    CHECK(!strstr(r.body, "private-"));
    sbj *expected = sbj_parse_cstr("{\"fast\":7,\"normal\":1,\"high\":1,\"dead\":1,\"untested\":0}");
    CHECK(sbj_equal(expected, sbj_get(r.json, "latency")));
    sbj_free(expected);
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

/* ======================================================================
 * /api/auth/...
 * ====================================================================== */

TEST(auth_login_and_session) {
    sb_test_server t;
    sb_test_response r = {0};
    char *token = NULL;
    REQUIRE(sb_test_server_start(&t) == 0);

    /* "the seeded administrator must be able to log in" */
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"admin\",\"password\":\"contract-admin-password\"}",
         NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "role"), "admin");
    CHECK_STR(str_of(r.json, "username"), "admin");
    CHECK(sbj_is_string(sbj_get(r.json, "token")));
    CHECK_EQ_INT(sbj_obj_len(r.json), 3);
    token = sb_strdup(str_of(r.json, "token"));
    sb_auth_claims claims = {0};
    CHECK(token && sb_auth_verify_token("contract-jwt-secret", token, &claims));
    CHECK_STR(claims.username, "admin");
    CHECK_STR(claims.role, "admin");
    sb_auth_claims_free(&claims);

    /* Username defaults to "admin" when absent or null. */
    call(&t, &r, "POST", "/api/auth/login", "{\"password\":\"contract-admin-password\"}", NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "username"), "admin");
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":null,\"password\":\"contract-admin-password\"}",
         NO_AUTH);
    CHECK_EQ_INT(r.status, 200);

    /* Credential and validation failures. */
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"admin\",\"password\":\"wrong\"}", NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid credentials");
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"nobody\",\"password\":\"contract-admin-password\"}",
         NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid credentials");
    call(&t, &r, "POST", "/api/auth/login", "[]", NO_AUTH);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "POST", "/api/auth/login", "not json", NO_AUTH);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "POST", "/api/auth/login", NULL, NO_AUTH);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":5,\"password\":\"x\"}", NO_AUTH);
    CHECK_ERROR(r, 400, "username must be a string");
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"admin\"}", NO_AUTH);
    CHECK_ERROR(r, 400, "password must be a non-empty string");
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"admin\",\"password\":\"\"}", NO_AUTH);
    CHECK_ERROR(r, 400, "password must be a non-empty string");
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"admin\",\"password\":7}", NO_AUTH);
    CHECK_ERROR(r, 400, "password must be a non-empty string");

    /* "session inspection must return verified JWT claims" */
    call(&t, &r, "GET", "/api/auth/session", NULL, token);
    CHECK_EQ_INT(r.status, 200);
    CHECK(sbj_get_bool(r.json, "authenticated", false));
    CHECK_STR(str_of(r.json, "username"), "admin");
    CHECK_STR(str_of(r.json, "role"), "admin");
    CHECK_EQ_INT(sbj_obj_len(r.json), 3);
    call(&t, &r, "GET", "/api/auth/session", NULL, NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid or expired token");
    call(&t, &r, "GET", "/api/auth/session", NULL, "not-a-jwt");
    CHECK_ERROR(r, 401, "Invalid or expired token");
    char *foreign = sb_auth_create_token("another-secret", "id", "admin", "admin");
    call(&t, &r, "GET", "/api/auth/session", NULL, foreign);
    CHECK_ERROR(r, 401, "Invalid or expired token");
    free(foreign);
    const char *const basic[] = {"Authorization: Basic YWRtaW46YWRtaW4=", NULL};
    call_h(&t, &r, "GET", "/api/auth/session", NULL, NO_AUTH, basic);
    CHECK_ERROR(r, 401, "Invalid or expired token");

    free(token);
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

/* ======================================================================
 * /api/users*
 * ====================================================================== */

TEST(passwords_with_nul_create_login_and_reset) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);
    call(&t, &r, "POST", "/api/users",
         "{\"username\":\"nul-password\",\"password\":\"pass\\u0000word\"}", ADMIN);
    REQUIRE(r.status == 200);
    char *path = sb_asprintf("/api/users/%s/password", str_of(r.json, "id"));
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"nul-password\",\"password\":\"pass\\u0000word\"}", NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"nul-password\",\"password\":\"pass\"}", NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid credentials");
    call(&t, &r, "POST", path, "{\"password\":\"new\\u0000password\"}", ADMIN);
    CHECK_SUCCESS(r);
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"nul-password\",\"password\":\"new\\u0000password\"}", NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"nul-password\",\"password\":\"new\"}", NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid credentials");
    free(path);
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

TEST(usernames_with_nul_preserve_identity_session_and_audit) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);
    const char *create = "{\"username\":\"admin\\u0000other\",\"password\":\"other-password\",\"role\":\"admin\"}";
    call(&t, &r, "POST", "/api/users", create, ADMIN);
    REQUIRE(r.status == 200);
    sbj *expected = sbj_strn("admin\0other", 11);
    CHECK(sbj_equal(sbj_get(r.json, "username"), expected));
    call(&t, &r, "POST", "/api/users", create, ADMIN);
    CHECK_ERROR(r, 409, "Username already exists");
    call(&t, &r, "POST", "/api/auth/login", create, NO_AUTH);
    REQUIRE(r.status == 200);
    CHECK(sbj_equal(sbj_get(r.json, "username"), expected));
    char *token = sb_strdup(str_of(r.json, "token"));
    call(&t, &r, "GET", "/api/auth/session", NULL, token);
    CHECK_EQ_INT(r.status, 200);
    CHECK(sbj_equal(sbj_get(r.json, "username"), expected));
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"admin\",\"password\":\"other-password\"}", NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid credentials");
    call(&t, &r, "GET", "/api/users", NULL, ADMIN);
    size_t matches = 0;
    const sbj *item;
    SBJ_ARR_FOREACH(r.json, i, item) {
        if (sbj_equal(sbj_get(item, "username"), expected)) ++matches;
    }
    CHECK_EQ_INT(matches, 1);
    call(&t, &r, "PUT", "/api/settings", "{\"general\":{\"app_name\":\"NUL actor\"}}", token);
    CHECK_EQ_INT(r.status, 200);
    call(&t, &r, "GET", "/api/users/audit", NULL, ADMIN);
    matches = 0;
    SBJ_ARR_FOREACH(r.json, i, item) {
        if (sbj_equal(sbj_get(item, "actor"), expected)) ++matches;
    }
    CHECK_EQ_INT(matches, 1);
    call(&t, &r, "POST", "/api/users",
         "{\"username\":\"\\u0000\",\"password\":\"leading-nul\"}", ADMIN);
    CHECK_EQ_INT(r.status, 200);
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"\\u0000\",\"password\":\"leading-nul\"}", NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    sbj_free(expected);
    free(token);
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

TEST(user_administration) {
    sb_test_server t;
    sb_test_response r = {0};
    char *viewer_id = NULL, *viewer_token = NULL, *self_id = NULL, *path = NULL;
    REQUIRE(sb_test_server_start(&t) == 0);

    /* "administrators must be able to create viewers without leaking hashes" */
    call(&t, &r, "POST", "/api/users",
         "{\"username\":\"contract-viewer\",\"password\":\"viewer-password\",\"role\":\"viewer\"}", ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "role"), "viewer");
    CHECK_STR(str_of(r.json, "username"), "contract-viewer");
    CHECK(!sbj_has(r.json, "password_hash"));
    CHECK(sbj_is_string(sbj_get(r.json, "created_at")));
    CHECK_EQ_INT(sbj_obj_len(r.json), 4);
    viewer_id = sb_strdup(str_of(r.json, "id"));
    REQUIRE(viewer_id && *viewer_id);

    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"contract-viewer\",\"password\":\"viewer-password\"}",
         NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "role"), "viewer");
    viewer_token = sb_strdup(str_of(r.json, "token"));
    REQUIRE(viewer_token);

    /* Viewers keep read access but are blocked before mutations run (the
     * C++ contract uses /api/proxy/nodes; the admin group has equivalents). */
    call(&t, &r, "GET", "/api/settings", NULL, viewer_token);
    CHECK_ERROR(r, 403, "Admin role required");
    call(&t, &r, "PUT", "/api/settings", "{\"general\":{\"app_name\":\"viewer\"}}", viewer_token);
    CHECK_ERROR(r, 403, "Viewer role is read-only");
    call(&t, &r, "POST", "/api/wireguard/peers", "{}", viewer_token);
    CHECK_ERROR(r, 403, "Viewer role is read-only");

    /* "user administration must require the admin role" */
    call(&t, &r, "GET", "/api/users", NULL, viewer_token);
    CHECK_ERROR(r, 403, "Admin role required");
    call(&t, &r, "GET", "/api/users/audit", NULL, viewer_token);
    CHECK_ERROR(r, 403, "Admin role required");

    call(&t, &r, "GET", "/api/users", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK(sbj_is_array(r.json));
    CHECK_EQ_INT(sbj_arr_len(r.json), 2);
    const sbj *user;
    SBJ_ARR_FOREACH(r.json, i, user) {
        CHECK(!sbj_has(user, "password_hash"));
        CHECK_EQ_INT(sbj_obj_len(user), 4);
    }

    /* Creation validation, in the C++ order. */
    call(&t, &r, "POST", "/api/users", "[1]", ADMIN);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "POST", "/api/users", "{\"password\":\"long-enough\"}", ADMIN);
    CHECK_ERROR(r, 400, "username must be a non-empty string");
    call(&t, &r, "POST", "/api/users", "{\"username\":\"someone\"}", ADMIN);
    CHECK_ERROR(r, 400, "password must be a non-empty string");
    call(&t, &r, "POST", "/api/users", "{\"username\":\"someone\",\"password\":\"long-enough\",\"role\":1}",
         ADMIN);
    CHECK_ERROR(r, 400, "role must be a string");
    call(&t, &r, "POST", "/api/users", "{\"username\":\"someone\",\"password\":\"abc\"}", ADMIN);
    CHECK_ERROR(r, 400, "Username required, password must be at least 4 characters");
    call(&t, &r, "POST", "/api/users", "{\"username\":\"  \\t \",\"password\":\"long-enough\"}", ADMIN);
    CHECK_ERROR(r, 400, "Username required, password must be at least 4 characters");
    call(&t, &r, "POST", "/api/users", "{\"username\":\"someone\",\"password\":\"long-enough\",\"role\":\"root\"}",
         ADMIN);
    CHECK_ERROR(r, 400, "Role must be admin, operator or viewer");
    call(&t, &r, "POST", "/api/users", "{\"username\":\"contract-viewer\",\"password\":\"long-enough\"}", ADMIN);
    CHECK_ERROR(r, 409, "Username already exists");
    /* Role defaults to viewer; null role too. */
    call(&t, &r, "POST", "/api/users", "{\"username\":\"defaulted\",\"password\":\"long-enough\",\"role\":null}",
         ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "role"), "viewer");

    /* "administrators must be able to reset another user's password" */
    free(path);
    path = sb_asprintf("/api/users/%s/password", viewer_id);
    call(&t, &r, "POST", path, "{\"password\":\"replacement-password\"}", ADMIN);
    CHECK_SUCCESS(r);
    CHECK_EQ_INT(sbj_obj_len(r.json), 1);
    call(&t, &r, "POST", "/api/auth/login",
         "{\"username\":\"contract-viewer\",\"password\":\"replacement-password\"}", NO_AUTH);
    CHECK_EQ_INT(r.status, 200);
    call(&t, &r, "POST", "/api/auth/login", "{\"username\":\"contract-viewer\",\"password\":\"viewer-password\"}",
         NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid credentials");
    call(&t, &r, "POST", path, "{\"password\":\"abc\"}", ADMIN);
    CHECK_ERROR(r, 400, "Password must be at least 4 characters");
    call(&t, &r, "POST", path, "{}", ADMIN);
    CHECK_ERROR(r, 400, "password must be a non-empty string");
    call(&t, &r, "POST", path, "\"text\"", ADMIN);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "POST", path, "{\"password\":\"replacement-password\"}", viewer_token);
    CHECK_ERROR(r, 401, "Invalid or expired token"); /* password reset revoked it */
    call(&t, &r, "POST", "/api/users/missing-user/password", "{\"password\":\"replacement-password\"}", ADMIN);
    CHECK_ERROR(r, 404, "User not found");

    /* "administrators must not delete their own account" */
    self_id = admin_id(&t);
    REQUIRE(self_id);
    free(path);
    path = sb_asprintf("/api/users/%s", self_id);
    call(&t, &r, "DELETE", path, NULL, ADMIN);
    CHECK_ERROR(r, 400, "You cannot delete your own account");

    /* "administrators must be able to remove another user" */
    free(path);
    path = sb_asprintf("/api/users/%s", viewer_id);
    call(&t, &r, "DELETE", path, NULL, ADMIN);
    CHECK_SUCCESS(r);
    call(&t, &r, "DELETE", "/api/users/does-not-exist", NULL, ADMIN);
    CHECK_SUCCESS(r);

    /* A second admin cannot remove the last remaining admin. */
    call(&t, &r, "POST", "/api/users", "{\"username\":\"second-admin\",\"password\":\"second-pass\",\"role\":\"admin\"}",
         ADMIN);
    CHECK_EQ_INT(r.status, 200);
    char *second_id = sb_strdup(str_of(r.json, "id"));
    char *second_token = sb_test_token(&t, second_id, "second-admin", "admin");
    free(path);
    path = sb_asprintf("/api/users/%s", self_id);
    call(&t, &r, "DELETE", path, NULL, second_token);
    CHECK_SUCCESS(r);
    call(&t, &r, "DELETE", "/api/users/unknown", NULL, second_token);
    CHECK_SUCCESS(r);
    free(path);
    path = sb_asprintf("/api/users/%s", second_id);
    /* An unregistered token cannot impersonate a non-existent administrator. */
    char *other_token = sb_auth_create_token(t.jwt_secret, "someone-else", "ghost", "admin");
    call(&t, &r, "DELETE", path, NULL, other_token);
    CHECK_ERROR(r, 401, "Invalid or expired token");
    sb_err last_admin_error = {0};
    CHECK_EQ_INT(sb_store_delete_user(t.store, "someone-else", second_id, &last_admin_error), -1);
    CHECK_STR(last_admin_error.msg, "Cannot delete the last admin");
    free(other_token);
    free(t.token); t.token = sb_strdup(second_token);
    free(second_token);
    free(second_id);

    /* "successful administrative mutations must be audit logged" */
    call(&t, &r, "GET", "/api/users/audit", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK(sbj_is_array(r.json));
    bool created_logged = false, deleted_logged = false, failure_logged = false;
    const sbj *entry;
    SBJ_ARR_FOREACH(r.json, i, entry) {
        CHECK_EQ_INT(sbj_obj_len(entry), 5);
        CHECK(sbj_is_integer(sbj_get(entry, "id")));
        CHECK(sbj_is_string(sbj_get(entry, "ts")));
        if (sb_streq(str_of(entry, "actor"), "admin") && sb_streq(str_of(entry, "action"), "POST") &&
            sb_streq(str_of(entry, "target"), "/api/users"))
            created_logged = true;
        if (sb_streq(str_of(entry, "action"), "DELETE") &&
            sb_starts_with(str_of(entry, "target"), "/api/users/"))
            deleted_logged = true;
        if (sb_streq(str_of(entry, "target"), "/api/users/missing-user/password")) failure_logged = true;
    }
    CHECK(created_logged);
    CHECK(deleted_logged);
    CHECK(!failure_logged); /* only 2xx mutations are audited */

    free(path);
    free(self_id);
    free(viewer_id);
    free(viewer_token);
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

/* ======================================================================
 * /api/settings*
 * ====================================================================== */

TEST(settings_merge_and_mutation) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);

    /* "settings must merge persisted values with runtime defaults" */
    call(&t, &r, "GET", "/api/settings", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK(!sbj_has(r.json, "wireguard_interface") && !sbj_has(r.json, "wg_server_key"));
    CHECK_STR(str_of(sbj_get(r.json, "general"), "app_name"), "sb-easy");
    CHECK(sbj_is_object(sbj_get(r.json, "singbox_connection")));

    /* "settings mutations must persist supported sections" */
    call(&t, &r, "PUT", "/api/settings", "{\"general\":{\"app_name\":\"contract-panel\"}}", ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(sbj_get(r.json, "general"), "app_name"), "contract-panel");
    CHECK(!sbj_has(r.json, "wireguard_interface"));
    call(&t, &r, "PUT", "/api/settings",
         "{\"wireguard_interface\":{\"listen_port\":51999,\"dns\":null,\"extra\":\"kept\"},\"bogus\":{\"x\":1}}",
         ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK(!sbj_has(r.json, "wireguard_interface"));
    CHECK(!sbj_has(r.json, "bogus"));
    call(&t, &r, "GET", "/api/settings", NULL, ADMIN);
    CHECK_STR(str_of(sbj_get(r.json, "general"), "app_name"), "contract-panel");


    call(&t, &r, "PUT", "/api/settings", "[]", ADMIN);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "PUT", "/api/settings", "", ADMIN);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");

    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

TEST(backup_restore_and_config_downloads) {
    sb_test_server t;
    sb_test_response r = {0};
    char *enabled_a = NULL, *enabled_b = NULL, *disabled = NULL, *path = NULL, *backup = NULL;
    REQUIRE(sb_test_server_start(&t) == 0);

    /* Seed the same sections the C++ contract created over other routes:
     * three nodes (one disabled), one subscription, one WireGuard peer. */
    enabled_a = store_node(&t, "Node A", "shadowsocks", true, "{\"method\":\"aes-256-gcm\",\"password\":\"a\"}");
    enabled_b = store_node(&t, "Node B", "trojan", true, "{\"password\":\"b\"}");
    disabled = store_node(&t, "Node C", "shadowsocks", false, "{\"method\":\"aes-128-gcm\",\"password\":\"c\"}");
    REQUIRE(enabled_a && enabled_b && disabled);
    sb_subscription sub, created_sub;
    sb_subscription_init(&sub);
    sb_subscription_init(&created_sub);
    sb_str_set(&sub.name, "Fixture");
    sub.name_len = strlen(sub.name);
    sb_str_set(&sub.url, "http://127.0.0.1:9/fixture");
    sub.url_len = strlen(sub.url);
    sb_err err = {0};
    CHECK(sb_store_create_subscription(t.store, &sub, &created_sub, &err) == 0);
    sb_subscription_free(&sub);
    sb_subscription_free(&created_sub);
    REQUIRE(sb_database_execute(sb_store_database(t.store),
        "INSERT INTO wireguard_peers(id,name,private_key,public_key,address) "
        "VALUES ('legacy','Backup peer','priv','pub','10.59.32.2/24')", &err) == 0);

    call(&t, &r, "GET", "/api/system/status", NULL, ADMIN);
    CHECK(!sbj_has(r.json, "wireguard"));
    CHECK_EQ_INT(sbj_get_int(sbj_get(r.json, "sing_box"), "node_count", -1), 3);
    CHECK_EQ_INT(sbj_get_int(sbj_get(r.json, "subscriptions"), "count", -1), 1);

    /* "settings backup must export nodes, peers, subscriptions, and settings" */
    call(&t, &r, "GET", "/api/settings/backup", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_EQ_INT(sbj_get_int(r.json, "version", -1), 1);
    CHECK_EQ_INT(sbj_arr_len(sbj_get(r.json, "proxy_nodes")), 3);
    CHECK_EQ_INT(sbj_arr_len(sbj_get(r.json, "wireguard_peers")), 1);
    CHECK_EQ_INT(sbj_arr_len(sbj_get(r.json, "subscriptions")), 1);
    CHECK(sbj_is_object(sbj_get(r.json, "app_settings")));
    CHECK(is_utc_timestamp(str_of(r.json, "exported_at")));
    CHECK_EQ_INT(sbj_obj_len(r.json), 6);
    backup = sb_strndup(r.body, r.body_len);

    /* "backup restore must idempotently upsert every exported data section" */
    call(&t, &r, "POST", "/api/settings/restore", backup, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    const sbj *restored = sbj_get(r.json, "restored");
    CHECK_EQ_INT(sbj_get_int(restored, "proxy_nodes", -1), 3);
    CHECK_EQ_INT(sbj_get_int(restored, "wireguard_peers", -1), 1);
    CHECK_EQ_INT(sbj_get_int(restored, "subscriptions", -1), 1);
    CHECK_EQ_INT(sbj_get_int(restored, "app_settings", -1), 3);
    call(&t, &r, "GET", "/api/system/status", NULL, ADMIN);
    CHECK_EQ_INT(sbj_get_int(sbj_get(r.json, "sing_box"), "node_count", -1), 3);

    call(&t, &r, "POST", "/api/settings/restore", "{\"proxy_nodes\":{}}", ADMIN);
    CHECK_ERROR(r, 400, "backup row sections must be arrays");
    call(&t, &r, "POST", "/api/settings/restore", "{\"app_settings\":[]}", ADMIN);
    CHECK_ERROR(r, 400, "backup app_settings must be an object");
    call(&t, &r, "POST", "/api/settings/restore", "[]", ADMIN);
    CHECK_ERROR(r, 400, "Request body must be a JSON object");
    call(&t, &r, "POST", "/api/settings/restore", "{}", ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_EQ_INT(sbj_obj_len(sbj_get(r.json, "restored")), 4);
    /* nlohmann value() type errors surface as "Invalid JSON request". */
    call(&t, &r, "POST", "/api/settings/restore", "{\"subscriptions\":[{\"id\":\"s\",\"url\":\"u\",\"name\":5}]}",
         ADMIN);
    CHECK_ERROR(r, 400, "Invalid JSON request: [json.exception.type_error.302] type must be string, but is number");

    /* "config download must render enabled proxy outbounds and auto group" */
    call(&t, &r, "GET", "/api/config/sing-box/outbounds", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK(sbj_is_array(r.json));
    CHECK_EQ_INT(sbj_arr_len(r.json), 3);

    /* "full config must render the self profile with runtime Clash settings" */
    call(&t, &r, "GET", "/api/config/sing-box/full", NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK(sbj_is_array(sbj_get(r.json, "outbounds")));
    const sbj *clash = sbj_get(sbj_get(r.json, "experimental"), "clash_api");
    CHECK_STR(str_of(clash, "external_controller"), "127.0.0.1:9/local");
    CHECK_STR(str_of(clash, "secret"), "local-secret");

    /* Single outbound download. */
    free(path);
    path = sb_asprintf("/api/config/sing-box/outbound/%s", enabled_b);
    call(&t, &r, "GET", path, NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "tag"), "Node B");
    CHECK_STR(str_of(r.json, "type"), "trojan");
    CHECK_STR(str_of(r.json, "server"), "proxy.example.com");
    CHECK_EQ_INT(sbj_get_int(r.json, "server_port", -1), 443);
    free(path);
    path = sb_asprintf("/api/config/sing-box/outbound/%s", disabled);
    call(&t, &r, "GET", path, NULL, ADMIN);
    CHECK_EQ_INT(r.status, 200);
    CHECK_STR(str_of(r.json, "tag"), "Node C");
    call(&t, &r, "GET", "/api/config/sing-box/outbound/missing", NULL, ADMIN);
    CHECK_ERROR(r, 404, "Node not found");

    free(path);
    free(backup);
    free(enabled_a);
    free(enabled_b);
    free(disabled);
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

/* ======================================================================
 * Retired WireGuard management routes cannot expose or modify archived peers.
 * ====================================================================== */
TEST(wireguard_management_removed) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);
    const char *routes[] = {"/api/wireguard/peers", "/api/wireguard/stats", "/api/wireguard/peers/legacy/config"};
    for (size_t i = 0; i < sizeof routes / sizeof *routes; ++i) {
        call(&t, &r, "GET", routes[i], NULL, ADMIN);
        CHECK_ERROR(r, 404, "API route not found");
    }
    call(&t, &r, "POST", "/api/wireguard/peers", "{}", ADMIN);
    CHECK_ERROR(r, 404, "API route not found");
    call(&t, &r, "POST", "/api/wireguard/sync", NULL, ADMIN);
    CHECK_ERROR(r, 404, "API route not found");
    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}

/* The C++ server registers no /api/one-time/... handler: those paths get the
 * JWT advice and then the structured API 404. */
TEST(one_time_paths_are_not_routed) {
    sb_test_server t;
    sb_test_response r = {0};
    REQUIRE(sb_test_server_start(&t) == 0);

    call(&t, &r, "GET", "/api/one-time/0123456789abcdef0123456789abcdef", NULL, ADMIN);
    CHECK_ERROR(r, 404, "API route not found");
    call(&t, &r, "GET", "/api/one-time/0123456789abcdef0123456789abcdef", NULL, NO_AUTH);
    CHECK_ERROR(r, 401, "Invalid or expired token");

    sb_test_response_free(&r);
    sb_test_server_stop(&t);
}
