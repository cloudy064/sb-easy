#include "SBEasyCore.h"
#include "desktop.h"
#include "sb/http_client.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
static bool bounded_text(const sbj* v, size_t limit, bool empty) {
    if (!sbj_is_string(v) || (!empty && !v->v.str.len) || v->v.str.len > limit ||
        memchr(v->v.str.ptr, 0, v->v.str.len))
        return false;
    for (size_t i = 0; i < v->v.str.len; ++i)
        if ((unsigned char)v->v.str.ptr[i] < 32 ||
            (unsigned char)v->v.str.ptr[i] == 127)
            return false;
    return true;
}
static bool identifier(const sbj* v) {
    return bounded_text(v, 64, false) &&
           strspn(v->v.str.ptr, "abcdefghijklmnopqrstuvwxyz0123456789-") ==
               v->v.str.len;
}
sbj* sbl_new_state(void) {
    sbj* s = sbj_object();
    sbj_set_int(s, "schema", 1);
    sbj_set_int(s, "revision", 0);
    sbj_set(s, "profiles", sbj_array());
    sbj_set_str(s, "selected_id", "");
    sbj_set_bool(s, "system_proxy", false);
    return s;
}
sbj* sbl_new_profile(const char* name) {
    sbj* p = sbj_object();
    char* id = sbl_uuid();
    sbj_set_str(p, "id", id);
    free(id);
    sbj_set_str(p, "name", name && *name ? name : "独立连接");
    sbj_set_str(p, "mode", "independent");
    sbj_set(p, "subscriptions", sbj_array());
    sbj_set(p, "settings", sbj_object());
    sbj_set_int(p, "refresh_minutes", 360);
    return p;
}
sbj* sbl_profile(sbj* state, const char* id) {
    sbj* ps = sbj_get(state, "profiles");
    for (size_t i = 0; i < sbj_arr_len(ps); ++i)
        if (sbj_string_is(sbj_get(sbj_arr_at(ps, i), "id"), id))
            return sbj_arr_at(ps, i);
    return NULL;
}
int sbl_validate_state(const sbj* s, sb_err* err) {
    const sbj* ps = sbj_get(s, "profiles");
    if (!sbj_is_object(s) || sbj_get_int(s, "schema", 0) != 1 ||
        sbj_get_int(s, "revision", -1) < 0 || !sbj_is_array(ps) ||
        sbj_arr_len(ps) > 32 || !bounded_text(sbj_get(s, "selected_id"), 64, true))
        goto bad;
    sb_strvec ids = {0};
    bool valid = true;
    for (size_t i = 0; i < sbj_arr_len(ps) && valid; ++i) {
        const sbj *p = sbj_arr_at(ps, i), *id = sbj_get(p, "id"),
                  *subs = sbj_get(p, "subscriptions");
        if (!identifier(id) || sb_strvec_contains(&ids, sbj_as_str(id, "")) ||
            !bounded_text(sbj_get(p, "name"), 128, false) || !sbj_is_array(subs) ||
            sbj_arr_len(subs) > 32 || !sbj_is_object(sbj_get(p, "settings"))) {
            valid = false;
            break;
        }
        sb_strvec_push(&ids, sbj_as_str(id, ""));
        const char* mode = sbj_get_str(p, "mode", "");
        if (strcmp(mode, "managed") && strcmp(mode, "independent")) {
            valid = false;
            break;
        }
        if (!strcmp(mode, "managed") &&
            (!sbl_url(sbj_get_str(p, "server", ""), true, NULL) ||
             !bounded_text(sbj_get(p, "token"), 8192, false))) {
            valid = false;
            break;
        }
        int64_t interval = sbj_get_int(p, "refresh_minutes", 360);
        if (interval != 0 && interval != 60 && interval != 360 && interval != 1440) {
            valid = false;
            break;
        }
        sb_strvec subids = {0};
        for (size_t j = 0; j < sbj_arr_len(subs) && valid; ++j) {
            const sbj *sub = sbj_arr_at(subs, j), *sid = sbj_get(sub, "id");
            const char* url = sbj_get_str(sub, "url", "");
            valid = identifier(sid) &&
                    !sb_strvec_contains(&subids, sbj_as_str(sid, "")) &&
                    bounded_text(sbj_get(sub, "name"), 128, false) &&
                    sbj_is_array(sbj_get(sub, "nodes")) &&
                    sbj_arr_len(sbj_get(sub, "nodes")) <= 256 &&
                    (!*url || sbl_url(url, true, NULL));
            if (valid)
                sb_strvec_push(&subids, sbj_as_str(sid, ""));
        }
        sb_strvec_free(&subids);
    }
    if (*sbj_get_str(s, "selected_id", "") &&
        !sb_strvec_contains(&ids, sbj_get_str(s, "selected_id", "")))
        valid = false;
    sb_strvec_free(&ids);
    if (valid)
        return 0;
bad:
    return sb_fail(err, SB_ERR_VALIDATION, "Invalid desktop profile repository");
}
int sbl_import(sbj* p, const char* name, const char* url, const char* body,
               sb_err* err) {
    if (!p || !name || !*name || strlen(name) > 128 || !body ||
        sbj_arr_len(sbj_get(p, "subscriptions")) >= 32 ||
        (url && *url && !sbl_url(url, true, err)))
        return sb_fail(err, SB_ERR_VALIDATION,
                       "Invalid subscription or subscription limit exceeded");
    char *message = NULL, *raw = sba_import_subscription(body, strlen(body), &message);
    if (!raw) {
        sb_fail(err, SB_ERR_VALIDATION, "%s",
                message && sb_starts_with(message, "Node DNS:")
                    ? message : "No supported proxy nodes were found in this subscription");
        free(message);
        return -1;
    }
    free(message);
    sbj* parsed = sbl_parse(raw, SBL_MAX_STATE, err);
    free(raw);
    if (!parsed)
        return -1;
    sbj* sub = sbj_object();
    char* id = sbl_uuid();
    sbj_set_str(sub, "id", id);
    free(id);
    sbj_set_str(sub, "name", name);
    sbj_set_str(sub, "url", url ? url : "");
    sbj_set(sub, "nodes", sbj_take(parsed, "nodes"));
    sbj_set(sub, "report", sbj_take(parsed, "report"));
    sbj_set_bool(sub, "node_dns_parsed", true);
    sbj_set_int(sub, "updated_at", (int64_t)time(NULL));
    sbj_arr_push(sbj_get_or_array(p, "subscriptions"), sub);
    sbj_free(parsed);
    return 0;
}
static sbj* subscription(sbj* p, const char* id) {
    sbj* subs = sbj_get(p, "subscriptions");
    for (size_t i = 0; i < sbj_arr_len(subs); ++i)
        if (sbj_string_is(sbj_get(sbj_arr_at(subs, i), "id"), id))
            return sbj_arr_at(subs, i);
    return NULL;
}
int sbl_refresh_subscription(sbj* p, const char* id, sb_err* err) {
    sbj* sub = subscription(p, id);
    const char* url = sbj_get_str(sub, "url", "");
    if (!sub || !sbl_url(url, true, err))
        return -1;
    char* etag_header = NULL;
    const char* etag = sbj_get_str(sub, "etag", "");
    /* Older snapshots stored just the nodes. A 304 cannot restore DNS
     * policies omitted by that parser, so fetch the full body once. */
    bool conditional = sbj_get_bool(sub, "node_dns_parsed", false) && *etag && !strpbrk(etag, "\r\n");
    if (conditional)
        etag_header = sb_asprintf("If-None-Match: %s", etag);
    const char* headers[] = {etag_header, NULL};
    sb_http_request req = {.url = url,
                           .headers = headers,
                           .timeout_ms = 15000,
                           .max_body_bytes = 512u * 1024u,
                           .user_agent = "sb-easy-linux/" SBL_VERSION};
    sb_http_response resp = {0};
    sb_err private_error = {0};
    int rc = sb_http_perform(&req, &resp, &private_error);
    free(etag_header);
    if (rc || (resp.status != 200 && !(resp.status == 304 && conditional))) {
        sb_http_response_free(&resp);
        return sb_fail(err, SB_ERR_UPSTREAM,
                       "Subscription refresh failed. The last valid nodes were kept.");
    }
    if (resp.status == 200) {
        char *message = NULL,
             *raw = sba_import_subscription(resp.body, resp.body_len, &message);
        if (!raw) {
            sb_http_response_free(&resp);
            sb_fail(err, SB_ERR_VALIDATION, "%s Previous nodes were kept.",
                    message && sb_starts_with(message, "Node DNS:")
                        ? message : "Updated subscription has no compatible nodes.");
            free(message);
            return -1;
        }
        free(message);
        sbj* parsed = sbl_parse(raw, SBL_MAX_STATE, err);
        free(raw);
        if (!parsed) {
            sb_http_response_free(&resp);
            return -1;
        }
        sbj_set(sub, "nodes", sbj_take(parsed, "nodes"));
        sbj_set(sub, "report", sbj_take(parsed, "report"));
        sbj_set_bool(sub, "node_dns_parsed", true);
        sbj_free(parsed);
        if (resp.etag && strlen(resp.etag) <= 2048 && !strpbrk(resp.etag, "\r\n"))
            sbj_set_str(sub, "etag", resp.etag);
        else
            sbj_del(sub, "etag");
        char *user_info = sb_http_response_header(&resp, "subscription-userinfo"),
             *metadata = sba_subscription_metadata(user_info, (long long)time(NULL));
        free(user_info);
        sbj* meta = sbl_parse(metadata, 4096, NULL);
        free(metadata);
        if (meta)
            sbj_set(sub, "metadata", meta);
    }
    sbj_set_int(sub, "updated_at", (int64_t)time(NULL));
    sbj_del(sub, "last_error");
    sb_http_response_free(&resp);
    return 0;
}
int sbl_enroll(sbj* p, const char* url, const char* code, sb_err* err) {
    if (!sbl_url(url, true, err) || !code || !*code || strlen(code) > 4096 ||
        strpbrk(code, "\r\n"))
        return -1;
    sbj* device = sbj_object();
    sbj_set_str(device, "name", g_get_host_name());
    sbj_set_str(device, "platform", "linux");
    sbj_set_str(device, "client_version", SBL_VERSION);
    sb_device_enrollment_options opts = {
        .server = url, .code = code, .device = device, .timeout_ms = 15000};
    sb_device_credential cred = {0};
    sb_err private_error = {0};
    int rc = sb_enroll_device(&opts, &cred, &private_error);
    sbj_free(device);
    if (rc) {
        sb_device_credential_free(&cred);
        return sb_fail(
            err, SB_ERR_UPSTREAM,
            "Enrollment failed. Check the server and unused enrollment code.");
    }
    sbj_set_str(p, "mode", "managed");
    sbj_set_str(p, "server", cred.server);
    sbj_set_str(p, "token", cred.token);
    sbj_set_str(p, "host_id", cred.host_id);
    sbj_del(p, "config_sync");
    sbj_set_str(p, "name",
                cred.host_name && *cred.host_name ? cred.host_name : "托管连接");
    sb_device_credential_free(&cred);
    return 0;
}
static const sbj* saved_preferences(const sbj* p) {
    return sbj_get(sbj_get(sbj_get(p, "config_sync"), "agent_settings"),
                   "linux_preferences");
}

/* Project just the four desktop-owned fields. During the two-second status
 * poll, compare the borrowed nodes in place. Copy only for a sync request. */
static bool project_preferences(const sbj* p, sbj* output) {
    const sbj *saved = saved_preferences(p), *settings = sbj_get(p, "settings"),
              *subscriptions = sbj_get(p, "subscriptions");
    int64_t minutes = sbj_get_int(p, "refresh_minutes", 360);
    const sbj enabled = {.type = SBJ_BOOL, .v.b = true};
    const sbj interval = {.type = SBJ_INT, .v.i = minutes};
    const struct {
        const char* name;
        const sbj* value;
    } fields[] = {
        {"settings", sbj_obj_len(settings) ? settings : NULL},
        {"subscriptions", sbj_arr_len(subscriptions) ? subscriptions : NULL},
        {"system_proxy", sbj_get_bool(p, "system_proxy", false) ? &enabled : NULL},
        {"refresh_minutes", minutes != 360 ? &interval : NULL},
    };
    if (!output && saved && !sbj_is_object(saved))
        return true;
    for (size_t i = 0; i < G_N_ELEMENTS(fields); ++i) {
        const char* key = fields[i].name;
        const sbj* value = fields[i].value;
        if (output) {
            if (value)
                sbj_set(output, key, sbj_clone(value));
            else
                sbj_del(output, key);
        } else {
            const sbj* previous = sbj_get(saved, key);
            if (value ? !sbj_equal(value, previous) : previous != NULL)
                return true;
        }
    }
    return false;
}
static sbj* sync_preferences(const sbj* p) {
    const sbj* previous = saved_preferences(p);
    sbj* out = sbj_is_object(previous) ? sbj_clone(previous) : sbj_object();
    project_preferences(p, out);
    return out;
}
bool sbl_sync_pending(const sbj* p) {
    return sbj_get(p, "config_sync") && project_preferences(p, NULL);
}
static int sync_apply_preferences(sbj* p, const sbj* state, sb_err* err) {
    const sbj* preferences = sbj_get(sbj_get(state, "agent_settings"), "linux_preferences");
    if (preferences && !sbj_is_object(preferences))
        return sb_fail(err, SB_ERR_VALIDATION, "Invalid server Linux preferences");
    const sbj *settings = sbj_get(preferences, "settings"), *subscriptions = sbj_get(preferences, "subscriptions");
    if ((settings && !sbj_is_object(settings)) || (subscriptions && !sbj_is_array(subscriptions)) ||
        (sbj_has(preferences, "system_proxy") && !sbj_is_bool(sbj_get(preferences, "system_proxy"))))
        return sb_fail(err, SB_ERR_VALIDATION, "Invalid server Linux preferences");
    sbj_set(p, "settings", settings ? sbj_clone(settings) : sbj_object());
    sbj_set(p, "subscriptions", subscriptions ? sbj_clone(subscriptions) : sbj_array());
    sbj_set_int(p, "refresh_minutes", sbj_get_int(preferences, "refresh_minutes", 360));
    sbj_set_bool(p, "system_proxy", sbj_get_bool(preferences, "system_proxy", false));
    return 0;
}
static int sync_exchange(sbj* p, sb_agent_client* client, sbj** output, sb_err* err) {
    *output = NULL;
    sbj* remote = sb_agent_client_config_state(client, NULL, err);
    if (!remote) return -1;
    const sbj* snapshot = sbj_get(p, "config_sync");
    bool migrate = !snapshot && !sbj_get_bool(remote, "agent_settings_initialized", false) &&
                   !sbj_obj_len(sbj_get(remote, "agent_settings"));
    if (migrate || sbl_sync_pending(p)) {
        sbj* current = sync_preferences(p);
        const sbj* expected = snapshot ? snapshot : remote;
        sbj *update = sbj_object(), *settings = sbj_clone(sbj_get(expected, "agent_settings"));
        if (sbj_obj_len(current)) {
            sbj_set(settings, "linux_preferences", current);
        } else {
            sbj_free(current);
            sbj_del(settings, "linux_preferences");
        }
        sbj_set(update, "base_version", sbj_clone(sbj_get(expected, "base_version")));
        sbj_set(update, "patch_version", sbj_clone(sbj_get(expected, "patch_version")));
        sbj_set(update, "patch", sbj_clone(sbj_get(expected, "patch")));
        sbj_set(update, "agent_settings", settings);
        if (!sbj_equal(sbj_get(update, "patch"), sbj_get(remote, "patch")) ||
            !sbj_equal(settings, sbj_get(remote, "agent_settings"))) {
            sbj* accepted = sb_agent_client_config_state(client, update, err);
            if (!accepted) { sbj_free(update); sbj_free(remote); return -1; }
            sbj_free(remote); remote = accepted;
        }
        sbj_free(update);
    }
    *output = remote; return 0;
}
int sbl_sync_resolve_profile(sbj* p, bool keep_local, bool* changed, sb_err* err) {
    if (!sbj_string_is(sbj_get(p, "mode"), "managed"))
        return sb_fail(err, SB_ERR_VALIDATION, "Only managed profiles synchronize with the server");
    sb_agent_client_options opts = {.server = sbj_get_str(p, "server", ""),
        .token = sbj_get_str(p, "token", ""), .timeout_ms = 15000};
    sb_agent_client* client = sb_agent_client_new(&opts, err);
    if (!client) return -1;
    sbj* remote = sb_agent_client_config_state(client, NULL, err);
    sb_agent_client_free(client);
    if (!remote) return -1;
    if (!keep_local && sync_apply_preferences(p, remote, err)) { sbj_free(remote); return -1; }
    sbj_set(p, "config_sync", remote);
    return sbl_sync_profile(p, changed, err);
}
int sbl_sync_profile(sbj* p, bool* changed, sb_err* err) {
    *changed = false;
    if (!sbj_string_is(sbj_get(p, "mode"), "managed"))
        return 0;
    sb_agent_client_options opts = {.server = sbj_get_str(p, "server", ""),
                                    .token = sbj_get_str(p, "token", ""),
                                    .timeout_ms = 15000};
    sb_err private_error = {0};
    sb_agent_client* client = sb_agent_client_new(&opts, &private_error);
    if (!client) return sb_fail(err, SB_ERR_VALIDATION, "Invalid management server credentials");
    sb_agent_client_proxy_capability(client, false);
    sbj* remote = NULL;
    if (!sync_exchange(p, client, &remote, &private_error)) {
        sb_agent_client_free(client);
        sbj* previous = sync_preferences(p);
        if (!sbj_has(p, "config_sync") && sbj_obj_len(previous)) sbj_set(p, "config_legacy_backup", sbj_clone(previous));
        if (sync_apply_preferences(p, remote, err)) { sbj_free(previous); sbj_free(remote); return -1; }
        sbj* next = sync_preferences(p);
        char* content = sbj_dump(sbj_get(remote, "config"), -1);
        *changed = strcmp(sbj_get_str(p, "source", ""), content) != 0 || !sbj_equal(previous, next);
        sbj_set_str(p, "source", content); sbj_set_str(p, "etag", sbj_get_str(remote, "etag", ""));
        sbj_set_int(p, "synced_at", (int64_t)time(NULL));
        sbj_set(p, "config_sync", remote);
        free(content); sbj_free(previous); sbj_free(next); return 0;
    }
    if (private_error.code != SB_ERR_NOT_FOUND) {
        sb_agent_client_free(client);
        return sb_fail(err, private_error.code, private_error.code == SB_ERR_CONFLICT ?
            "Configuration conflict. Local edits were retained; choose server configuration or keep local edits." :
            "Management sync failed. Saved configuration and pending changes were retained.");
    }
    memset(&private_error, 0, sizeof(private_error));
    sb_agent_config_response response = {0};
    int rc = client ? sb_agent_client_poll_config(client, sbj_get_str(p, "etag", ""),
                                                  &response, &private_error)
                    : -1;
    sb_agent_client_free(client);
    if (rc) {
        sb_agent_config_response_free(&response);
        return sb_fail(
            err, SB_ERR_UPSTREAM,
            "Management sync failed. The saved configuration is still available.");
    }
    if (response.modified) {
        sbj* config = sbl_parse(response.body, 1024u * 1024u, NULL);
        if (!sbj_is_object(config)) {
            sbj_free(config);
            sb_agent_config_response_free(&response);
            return sb_fail(err, SB_ERR_VALIDATION,
                           "Management server returned an invalid configuration");
        }
        sbj_free(config);
        sbj_set_str(p, "source", response.body);
        sbj_set_str(p, "etag", response.etag ? response.etag : "");
        *changed = true;
    }
    sbj_set_int(p, "synced_at", (int64_t)time(NULL));
    sb_agent_config_response_free(&response);
    return 0;
}
