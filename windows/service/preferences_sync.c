#include "preferences_sync.h"
#include "independent.h"
#include <stdlib.h>
#include <string.h>

void sbw_preferences_sync_stop(sbw_preferences_sync *s) {
    sbw_secret_free(s->password);
    sbw_secret_free(s->digest);
    sbw_secret_free(s->envelope_digest);
    SecureZeroMemory(s, sizeof *s);
}
void sbw_preferences_sync_expire(sbw_preferences_sync *s, uint64_t now) {
    if (s->password && now >= s->expires) sbw_preferences_sync_stop(s);
}
static sbj *conflict(sbw_error *error) {
    sbw_fail(error, "PREFERENCES_CONFLICT", "The shared archive changed or was removed. Review it again.");
    return NULL;
}
static char *digest(const sbj *value, sbw_error *error) {
    char *plain = sbj_dump(value, -1);
    char *hash = sbw_local_content_hash(plain);
    sbw_secret_free(plain);
    if (!hash) sbw_fail(error, "ARCHIVE_INVALID", "The archive could not be compared.");
    return hash;
}
static sbj *status(const sbw_preferences_sync *s, const char *state) {
    sbj *result = sbj_object();
    sbj_set_str(result, "state", state);
    sbj_set_int(result, "revision", s->revision);
    return result;
}
static sbj *names(const sbj *rows, size_t first, const char *key) {
    sbj *out = sbj_array();
    for (size_t i = first; i < sbj_arr_len(rows); ++i)
        sbj_arr_push(out, sbj_clone(sbj_get(sbj_arr_at(rows, i), key)));
    return out;
}
static sbj *send_changes(sbw_preferences_sync *s, sbw_preferences_cloud *cloud, const sbj *session,
    const sbj *identity, const sbj *remote, bool initial, HANDLE cancel, sbw_error *error) {
    sbj *local = sbw_preferences_portable(identity, s->groups, error);
    if (!local) return NULL;
    sbj *result = NULL, *payload = NULL, *encrypted = NULL, *saved = NULL;
    char *hash = digest(local, error);
    if (!hash) goto done;
    if (s->pending && strcmp(s->digest, hash)) {
        sbw_fail(error, "PREFERENCES_LOCAL_CONFLICT", "Local subscriptions changed after the preview.");
        goto done;
    }
    if (!s->pending && s->digest && !strcmp(s->digest, hash)) {
        result = status(s, "current");
        goto done;
    }
    sbw_secret_free(s->digest);
    s->digest = hash;
    hash = NULL;
    if (initial && s->revision > 0) {
        bool deleted = sbj_get_bool(remote, "deleted", false);
        if (!deleted) {
            payload = sbw_preferences_decrypt(sbj_get(remote, "envelope"), s->password, error);
            if (!payload) goto done;
            sbj *empty = sbw_independent_identity();
            sbj *valid = sbw_preferences_merge_sync(empty, payload, error);
            sbj_free(empty);
            if (!valid) goto done;
            sbj_free(valid);
            if (sbj_equal(local, payload)) { result = status(s, "current"); goto done; }
        }
        /* Confirm a different existing archive or a tombstone separately.
         * Equality is checked on plaintext, never the random IV or salt. */
        const sbj *incoming = sbj_get(payload, "preferences"), *prefs = sbj_get(local, "preferences");
        s->pending = true;
        result = status(s, "overwrite");
        sbj_set_bool(result, "deleted", deleted);
        sbj_set_int(result, "remote_subscriptions", (int64_t)sbj_arr_len(sbj_get(incoming, "local_subscriptions")));
        sbj_set_int(result, "remote_groups", (int64_t)sbj_arr_len(sbj_get(incoming, "groups")));
        sbj_set(result, "subscriptions", names(sbj_get(prefs, "local_subscriptions"), 0, "name"));
        sbj_set(result, "groups", names(sbj_get(prefs, "groups"), 0, "label"));
        goto done;
    }
    encrypted = sbw_preferences_encrypt(local, s->password, error);
    if (!encrypted) goto done;
    saved = sbw_preferences_cloud_portable(cloud, session, s->revision, encrypted, cancel, error);
    if (!saved) goto done;
    s->revision = sbj_get_int(saved, "revision", 0);
    sbw_secret_free(s->envelope_digest);
    s->envelope_digest = digest(sbj_get(saved, "envelope"), error);
    if (!s->envelope_digest) goto done;
    s->pending = false;
    result = status(s, "sent");
done:
    sbw_secret_free(hash);
    sbj_free(local); sbj_free(payload); sbj_free(encrypted); sbj_free(saved);
    return result;
}
static sbj *receive_changes(sbw_preferences_sync *s, const sbj *identity, const sbj *remote,
    sbj **apply, sbw_error *error) {
    sbj *payload = sbw_preferences_decrypt(sbj_get(remote, "envelope"), s->password, error);
    if (!payload) return NULL;
    sbj *empty = identity ? NULL : sbw_independent_identity();
    sbj *merged = sbw_preferences_merge_sync(identity ? identity : empty, payload, error);
    sbj_free(empty); sbj_free(payload);
    if (!merged) return NULL;
    const sbj *subs = sbj_get(merged, "local_subscriptions"), *groups = sbj_get(merged, "windows_local_groups");
    size_t old_subs = sbj_arr_len(sbj_get(identity, "local_subscriptions"));
    size_t old_groups = sbj_arr_len(sbj_get(identity, "windows_local_groups"));
    if (s->pending) {
        /* Rebuild the exact proposed result using current local data, so an
         * old confirmation cannot authorize a new route or another profile. */
        char *hash = digest(merged, error);
        bool same = hash && !strcmp(hash, s->digest);
        sbw_secret_free(hash);
        if (!same) {
            sbj_free(merged);
            sbw_fail(error, "PREFERENCES_LOCAL_CONFLICT", "Local settings changed after the preview.");
            return NULL;
        }
    }
    if (old_subs == sbj_arr_len(subs) && old_groups == sbj_arr_len(groups)) {
        sbj_free(merged);
        s->pending = false;
        return status(s, "current");
    }
    bool append_only = old_subs && old_groups == sbj_arr_len(groups) &&
        sbj_equal(sbj_get(identity, "windows_routing"), sbj_get(merged, "windows_routing"));
    if (s->pending || (s->reviewed && s->auto_add && append_only)) {
        s->reviewed = true;
        s->pending = false;
        *apply = merged;
        return status(s, "applied");
    }
    sbw_secret_free(s->digest);
    s->digest = digest(merged, error);
    if (!s->digest) { sbj_free(merged); return NULL; }
    s->pending = true;
    sbj *result = status(s, "preview");
    sbj_set(result, "subscriptions", names(subs, old_subs, "name"));
    sbj_set(result, "groups", names(groups, old_groups, "label"));
    sbj_set_bool(result, "first", old_subs == 0);
    sbj_free(merged);
    return result;
}
static sbj *check_remote(sbw_preferences_sync *s, sbw_preferences_cloud *cloud, const sbj *session,
    const sbj *identity, const sbj *remote, HANDLE cancel, sbj **apply, sbw_error *error) {
    int64_t revision = sbj_get_int(remote, "revision", 0);
    bool initial = s->revision < 0, changed = revision != s->revision;
    if (revision < s->revision || (!initial && changed && (s->sending || s->pending)) ||
        (sbj_get_bool(remote, "deleted", false) && !(s->sending && (initial || s->pending)))) return conflict(error);
    char *hash = digest(sbj_get(remote, "envelope"), error);
    if (!hash) return NULL;
    if (!changed && strcmp(s->envelope_digest, hash)) { sbw_secret_free(hash); return conflict(error); }
    sbw_secret_free(s->envelope_digest);
    s->envelope_digest = hash;
    s->revision = revision;
    if (s->sending) return send_changes(s, cloud, session, identity, remote, initial, cancel, error);
    if (!revision) return status(s, "waiting");
    if (!changed && !s->pending) return status(s, "current");
    return receive_changes(s, identity, remote, apply, error);
}
sbj *sbw_preferences_sync_call(sbw_preferences_sync *s, sbw_preferences_cloud *cloud,
    const sbj *identity, const sbj *params, HANDLE cancel, sbj **apply, sbw_error *error) {
    *apply = NULL;
    const sbj *session = sbj_get(params, "session_id"), *action = sbj_get(params, "action");
    if (!sbw_preferences_cloud_session(cloud, session)) {
        sbw_fail(error, "PREFERENCES_AUTH_REQUIRED", "Sign in again to synchronize.");
        return NULL;
    }
    sbw_preferences_sync_expire(s, GetTickCount64());
    if (sbj_string_is(action, "stop") && sbj_obj_len(params) == 2) {
        sbw_preferences_sync_stop(s);
        return status(s, "stopped");
    }
    if (sbj_string_is(action, "start")) {
        const sbj *direction = sbj_get(params, "direction");
        bool sending = sbj_string_is(direction, "send");
        if (sbj_obj_len(params) != 5 || (!sending && !sbj_string_is(direction, "receive")) ||
            !sbj_is_bool(sbj_get(params, sending ? "groups" : "auto_add")) ||
            !sbw_json_string(sbj_get(params, "password"), 1024, false) ||
            strlen(sbj_get_str(params, "password", "")) < 12) goto invalid;
        sbw_preferences_sync_stop(s);
        s->password = sb_strdup(sbj_get_str(params, "password", ""));
        s->sending = sending;
        s->groups = sbj_get_bool(params, "groups", false);
        s->auto_add = sbj_get_bool(params, "auto_add", false);
        s->revision = -1;
    } else if (!s->password) {
        sbw_fail(error, "PREFERENCES_PREVIEW_EXPIRED", "Start a new synchronization session.");
        return NULL;
    } else if (s->pending) {
        if (!sbj_string_is(action, "confirm") || sbj_obj_len(params) != 3 ||
            !sbj_is_integer(sbj_get(params, "revision")) || sbj_get_int(params, "revision", -1) != s->revision) goto invalid;
    } else if (!sbj_string_is(action, "poll") || sbj_obj_len(params) != 2) goto invalid;
    if (!s->sending && identity && !sbw_identity_is_independent(identity)) {
        sbw_preferences_sync_stop(s);
        sbw_fail(error, "PORTABLE_MODE", "Receiving requires independent mode.");
        return NULL;
    }
    sbj *remote = sbw_preferences_cloud_portable(cloud, session, 0, NULL, cancel, error);
    sbj *result = remote ? check_remote(s, cloud, session, identity, remote, cancel, apply, error) : NULL;
    sbj_free(remote);
    if (result) s->expires = GetTickCount64() + (s->pending ? 300000 : 90000);
    else sbw_preferences_sync_stop(s);
    return result;
invalid:
    sbw_preferences_sync_stop(s);
    sbw_fail(error, "INVALID_REQUEST", "Invalid synchronization session or confirmation.");
    return NULL;
}
