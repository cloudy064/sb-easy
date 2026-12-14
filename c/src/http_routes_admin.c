/* HTTP routes for configuration center administration and downloads. */
#include "http_internal.h"

#include <ctype.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sb/config_renderer.h"
#include "sb/types.h"

#ifndef SB_EASY_VERSION
#define SB_EASY_VERSION "1.0.0"
#endif

#define S(x) ((x) ? (x) : "")

/* Borrow record fields only while rendering. The store result owns them. */
static sb_proxy_node renderer_node_view(const sb_proxy_record *r) {
    return (sb_proxy_node){
        .id = r->id, .id_len = strlen(r->id),
        .tag = r->tag, .tag_len = r->tag_len,
        .type = r->node_type, .type_len = r->node_type_len,
        .enabled = r->enabled,
        .server = r->server, .server_len = r->server_len, .server_port = r->server_port,
        .protocol_config = r->protocol_config,
    };
}

/* bearer_token(): the trimmed token after a case-sensitive "Bearer "
 * prefix, or NULL when missing/empty. malloc'd. */
static char *bearer_token(const sb_http_req *req) {
    const char *authorization = sb_req_header(req, "Authorization");
    if (!authorization || strncmp(authorization, "Bearer ", 7) != 0) return NULL;
    char *token = sb_http_trim(authorization + 7);
    if (token && !*token) {
        free(token);
        return NULL;
    }
    return token;
}

static sbj *settings_view(sb_http_server *srv, sb_err *err) {
    sbj *settings = sb_store_app_settings(srv->store, err);
    if (!settings) return NULL;
    sbj_del(settings, "wireguard_interface");
    sbj_del(settings, "wg_server_key");
    return settings;
}

/* ======================================================================
 * /api/health, /api/system/...
 * ====================================================================== */

/* GET /api/health (public) */
static int handle_health(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *body = sbj_object();
    sbj_set_str(body, "status", "ok");
    sbj_set_str(body, "service", "sb-easy-c");
    sb_resp_json(resp, 200, body);
    return 0;
}

/* GET /api/system/status */
static int handle_system_status(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    int64_t nodes, subscriptions;
    if (sb_store_proxy_counts(req->server->store, &nodes, &subscriptions, err) != 0) return -1;
    sbj *body = sbj_object();
    sbj_set_str(body, "version", SB_EASY_VERSION);
    sbj_set_str(body, "status", "running");
    sbj *sing_box = sbj_object();
    sbj_set_int(sing_box, "node_count", nodes);
    sbj_set(body, "sing_box", sing_box);
    sbj *subs = sbj_object();
    sbj_set_int(subs, "count", subscriptions);
    sbj_set(body, "subscriptions", subs);
    sb_resp_json(resp, 200, body);
    return 0;
}

/* GET /api/system/dashboard */
static int handle_dashboard(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *summary = sb_store_dashboard(req->server->store, err);
    if (!summary) return -1;
    sbj_set_str(summary, "version", SB_EASY_VERSION);
    sb_resp_json(resp, 200, summary);
    return 0;
}

/* GET /api/system/logs */
static int handle_system_logs(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *body = sbj_object();
    sbj_set(body, "lines", sb_http_log_lines(req->server));
    sb_resp_json(resp, 200, body);
    return 0;
}

/* ======================================================================
 * /api/auth/...
 * ====================================================================== */

/* POST /api/auth/login (public) */
static int handle_auth_login(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sb_http_server *srv = req->server;
    sb_user_account user;
    sb_user_account_init(&user);
    const sbj *found;
    size_t username_len = 5;
    const char *username = "admin", *password;
    int rc = -1, status;

    sbj *body = sb_req_json_object(req, err);
    if (!body) goto done;
    found = sbj_get(body, "username");
    if (found && !sbj_is_null(found)) {
        if (!sbj_is_string(found)) {
            sb_fail(err, SB_ERR_VALIDATION, "username must be a string");
            goto done;
        }
        username_len = found->v.str.len;
        username = found->v.str.ptr;
    }
    password = sb_json_required_string(body, "password", err);
    if (!password) goto done;
    status = sb_store_find_user_by_username_n(srv->store, username, username_len, &user, err);
    if (status < 0) goto done;
    if (status == 0 || !sb_verify_password_n(password, sbj_get(body, "password")->v.str.len,
                                           user.password_hash)) {
        sb_fail(err, SB_ERR_AUTH, "Invalid credentials");
        goto done;
    }
    rc = sb_http_security_login(req, resp, user.id, "password", err);

done:
    sbj_free(body);
    sb_user_account_free(&user);
    return rc == 0 ? 0 : sb_http_json_failure(err);
}

/* GET /api/auth/session (public; verifies the bearer token itself) */
static int handle_auth_session(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sb_auth_claims claims;
    memset(&claims, 0, sizeof claims);
    char *token = bearer_token(req);
    bool valid = token && sb_auth_security_verify(req->server->security, token, &claims, err);
    free(token);
    if (!valid) {
        sb_auth_claims_free(&claims);
        return sb_fail(err, SB_ERR_AUTH, "Invalid or expired token");
    }
    sbj *body = sbj_object();
    sbj_set(body, "username", sbj_strn(S(claims.username), claims.username_len));
    sbj_set_str(body, "role", S(claims.role));
    sbj_set_bool(body, "authenticated", true);
    sb_auth_claims_free(&claims);
    sb_resp_json(resp, 200, body);
    return 0;
}

/* ======================================================================
 * /api/users*
 * ====================================================================== */

/* GET /api/users/audit */
static int handle_users_audit(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    if (sb_require_admin(req, err) != 0) return -1;
    sb_audit_entry_vec entries = {0};
    if (sb_store_list_audit(req->server->store, 200, &entries, err) != 0) {
        sb_audit_entry_vec_free(&entries);
        return sb_http_json_failure(err);
    }
    sbj *body = sbj_array();
    for (size_t i = 0; i < entries.len; ++i) sbj_arr_push(body, sb_audit_entry_to_json(&entries.items[i]));
    sb_audit_entry_vec_free(&entries);
    sb_resp_json(resp, 200, body);
    return 0;
}

/* GET /api/users */
static int handle_users_list(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    if (sb_require_admin(req, err) != 0) return -1;
    sb_user_account_vec users = {0};
    if (sb_store_list_users(req->server->store, &users, err) != 0) {
        sb_user_account_vec_free(&users);
        return sb_http_json_failure(err);
    }
    sbj *body = sbj_array();
    for (size_t i = 0; i < users.len; ++i) sbj_arr_push(body, sb_user_account_to_json(&users.items[i]));
    sb_user_account_vec_free(&users);
    sb_resp_json(resp, 200, body);
    return 0;
}

/* POST /api/users */
static int handle_users_create(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sb_http_server *srv = req->server;
    sb_user_account user;
    sb_user_account_init(&user);
    sbj *body = NULL;
    const sbj *found, *role_value = NULL;
    const char *username, *password, *role = "viewer";
    char *hash = NULL;
    bool blank;
    int rc = -1;

    if (sb_require_admin(req, err) != 0) goto done;
    body = sb_req_json_object(req, err);
    if (!body) goto done;
    username = sb_json_required_string(body, "username", err);
    if (!username) goto done;
    password = sb_json_required_string(body, "password", err);
    if (!password) goto done;
    found = sbj_get(body, "role");
    if (found && !sbj_is_null(found)) {
        if (!sbj_is_string(found)) {
            sb_fail(err, SB_ERR_VALIDATION, "role must be a string");
            goto done;
        }
        role_value = found;
        role = found->v.str.ptr;
    }
    size_t username_len = sbj_get(body, "username")->v.str.len;
    blank = true;
    for (size_t i = 0; i < username_len; ++i)
        if (!isspace((unsigned char)username[i])) { blank = false; break; }
    if (blank || sbj_get(body, "password")->v.str.len < 4) {
        sb_fail(err, SB_ERR_VALIDATION, "Username required, password must be at least 4 characters");
        goto done;
    }
    if (role_value && !sbj_string_is(role_value, "admin") && !sbj_string_is(role_value, "viewer") && !sbj_string_is(role_value, "operator")) {
        sb_fail(err, SB_ERR_VALIDATION, "Role must be admin, operator or viewer");
        goto done;
    }
    hash = sb_hash_password_n(password, sbj_get(body, "password")->v.str.len, err);
    if (!hash) goto done;
    if (sb_store_create_user_n(srv->store, username, username_len, hash, role, &user, err) != 0) goto done;
    sb_resp_json(resp, 200, sb_user_account_to_json(&user));
    rc = 0;
done:
    sbj_free(body);
    free(hash);
    sb_user_account_free(&user);
    return rc == 0 ? 0 : sb_http_json_failure(err);
}

/* DELETE /api/users/{id} */
static int handle_users_delete(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    if (sb_require_admin(req, err) != 0) return -1;
    if (!req->claims) return sb_fail(err, SB_ERR_AUTH, "Invalid or expired token");
    if (sb_store_delete_user(req->server->store, S(req->claims->subject), req->params[0], err) != 0)
        return sb_http_json_failure(err);
    sb_resp_success(resp);
    return 0;
}

/* POST /api/users/{id}/password */
static int handle_users_password(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *body = NULL;
    const char *password;
    char *hash = NULL;
    int rc = -1;

    if (sb_require_admin(req, err) != 0) goto done;
    body = sb_req_json_object(req, err);
    if (!body) goto done;
    password = sb_json_required_string(body, "password", err);
    if (!password) goto done;
    if (sbj_get(body, "password")->v.str.len < 4) {
        sb_fail(err, SB_ERR_VALIDATION, "Password must be at least 4 characters");
        goto done;
    }
    hash = sb_hash_password_n(password, sbj_get(body, "password")->v.str.len, err);
    if (!hash) goto done;
    if (sb_store_reset_user_password(req->server->store, req->params[0], hash, err) != 0 ||
        sb_auth_security_revoke(req->server->security, req->params[0], NULL, NULL, err) != 0) goto done;
    sb_resp_success(resp);
    rc = 0;
done:
    sbj_free(body);
    free(hash);
    return rc == 0 ? 0 : sb_http_json_failure(err);
}

/* ======================================================================
 * /api/settings*
 * ====================================================================== */

/* GET /api/settings */
static int handle_settings_get(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *settings = settings_view(req->server, err);
    if (!settings) return sb_http_json_failure(err);
    sb_resp_json(resp, 200, settings);
    return 0;
}

/* PUT /api/settings */
static int handle_settings_put(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *body = sb_req_json_object(req, err);
    if (!body) return -1;
    sbj_del(body, "wireguard_interface");
    int rc = sb_store_update_app_settings(req->server->store, body, err);
    sbj_free(body);
    if (rc != 0) return sb_http_json_failure(err);
    sbj *settings = settings_view(req->server, err);
    if (!settings) return sb_http_json_failure(err);
    sb_resp_json(resp, 200, settings);
    return 0;
}

/* GET /api/settings/backup */
static int handle_settings_backup(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *backup = sb_store_export_backup(req->server->store, err);
    if (!backup) return sb_http_json_failure(err);
    sbj_set_int(backup, "version", 1);
    char *now = sb_http_utc_now();
    if (!now) {
        sbj_free(backup);
        return sb_fail(err, SB_ERR_GENERIC, "UTC timestamp conversion failed");
    }
    sbj_set(backup, "exported_at", sbj_str_take(now));
    sb_resp_json(resp, 200, backup);
    return 0;
}

/* POST /api/settings/restore */
static int handle_settings_restore(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sbj *body = sb_req_json_object(req, err);
    if (!body) return -1;
    sbj *restored = sb_store_restore_backup(req->server->store, body, err);
    sbj_free(body);
    if (!restored) return sb_http_json_failure(err);
    sbj *out = sbj_object();
    sbj_set(out, "restored", restored);
    sb_resp_json(resp, 200, out);
    return 0;
}

/* ======================================================================
 * /api/config/sing-box/...
 * ====================================================================== */

/* GET /api/config/sing-box/full: the self host's profile rendered with the
 * panel's own Clash controller settings. */
static int handle_config_full(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sb_host host;
    sb_host_init(&host);
    sbj *config = NULL;
    if (sb_http_require_host(req->server, "self", &host, err) == 0)
        config = sb_http_self_config(req->server, &host, err);
    sb_host_free(&host);
    if (!config) return sb_http_json_failure(err);
    sb_resp_json(resp, 200, config);
    return 0;
}

/* GET /api/config/sing-box/outbounds */
static int handle_config_outbounds(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sb_proxy_record_vec records = {0};
    if (sb_store_list_proxy_nodes(req->server->store, &records, err) != 0)
        return sb_http_json_failure(err);
    sb_proxy_node *nodes = sb_xcalloc(records.len, sizeof *nodes);
    for (size_t i = 0; i < records.len; ++i)
        nodes[i] = renderer_node_view(&records.items[i]);
    sbj *outbounds = sb_config_generate_outbounds(nodes, records.len, err);
    free(nodes);
    sb_proxy_record_vec_free(&records);
    if (!outbounds) return sb_http_json_failure(err);
    sb_resp_json(resp, 200, outbounds);
    return 0;
}

/* GET /api/config/sing-box/outbound/{id} */
static int handle_config_outbound(sb_http_req *req, sb_http_resp *resp, sb_err *err) {
    sb_proxy_record record;
    sb_proxy_record_init(&record);
    sbj *outbound = NULL;
    if (sb_http_require_proxy(req->server, req->params[0], &record, err) == 0) {
        sb_proxy_node node = renderer_node_view(&record);
        outbound = sb_config_generate_outbound(&node, err);
    }
    sb_proxy_record_free(&record);
    if (!outbound) return sb_http_json_failure(err);
    sb_resp_json(resp, 200, outbound);
    return 0;
}

/* ====================================================================== */

void sb_http_register_admin_routes(sb_http_server *srv) {
    sb_http_route(srv, "GET", "/api/health", handle_health);
    sb_http_route(srv, "GET", "/api/system/status", handle_system_status);
    sb_http_route(srv, "GET", "/api/system/dashboard", handle_dashboard);
    sb_http_route(srv, "GET", "/api/system/logs", handle_system_logs);
    sb_http_route(srv, "POST", "/api/auth/login", handle_auth_login);
    sb_http_route(srv, "GET", "/api/auth/session", handle_auth_session);
    sb_http_route(srv, "GET", "/api/users/audit", handle_users_audit);
    sb_http_route(srv, "GET", "/api/users", handle_users_list);
    sb_http_route(srv, "POST", "/api/users", handle_users_create);
    sb_http_route(srv, "DELETE", "/api/users/{id}", handle_users_delete);
    sb_http_route(srv, "POST", "/api/users/{id}/password", handle_users_password);
    sb_http_route(srv, "GET", "/api/settings", handle_settings_get);
    sb_http_route(srv, "PUT", "/api/settings", handle_settings_put);
    sb_http_route(srv, "GET", "/api/settings/backup", handle_settings_backup);
    sb_http_route(srv, "POST", "/api/settings/restore", handle_settings_restore);
    sb_http_route(srv, "GET", "/api/config/sing-box/full", handle_config_full);
    sb_http_route(srv, "GET", "/api/config/sing-box/outbounds", handle_config_outbounds);
    sb_http_route(srv, "GET", "/api/config/sing-box/outbound/{id}", handle_config_outbound);
}
