#include "alert_delivery.h"
#include "sqlite_internal.h"
#include <curl/curl.h>
#include <stdlib.h>
#include <string.h>

static bool valid(const sb_alert_sink *sink) {
    if (sb_str_empty(sink->url) || strncmp(sink->url, "https://", 8) != 0 ||
        strlen(sink->url) > 4096 || strpbrk(sink->url, "#\r\n\t \\") ||
        (!sb_str_empty(sink->secret) && (strlen(sink->secret) < 16 || strlen(sink->secret) > 4096)))
        return false;
    sb_http_global_init();
    CURLU *url = curl_url();
    bool ok = url && curl_url_set(url, CURLUPART_URL, sink->url, CURLU_DISALLOW_USER) == CURLUE_OK;
    curl_url_cleanup(url);
    return ok;
}

static int execute(sqlite3_stmt *st, sb_err *err) {
    int rc = sbq_step_done(st, err);
    sqlite3_finalize(st);
    return rc;
}

/* Reuse a pending queue only with its original endpoint. A newly enabled
 * destination starts with currently active events, never historical recoveries. */
int sb_alert_configure(sb_database *database, const sb_alert_sink *sink, sb_err *err) {
    bool enabled = valid(sink);
    bool invalid = !enabled && !sb_str_empty(sink->url);
    char *destination = enabled ? sb_sha256_hex(sink->url, strlen(sink->url)) : sb_strdup("");
    int rc = -1;
    sb_database_lock(database);
    sqlite3 *db = sb_database_handle(database);
    if (sbq_begin(db, err) != 0) goto done;
    sqlite3_stmt *st = sbq_prepare(db,
        "UPDATE alert_delivery SET destination=?1,invalid=?2,last_attempt=0,last_success=0,"
        "last_status=0,failures=0,retry_at=0 WHERE id=1 AND (destination<>?1 OR invalid<>?2)", err);
    if (!st) goto rollback;
    sbq_bind_text(st, 1, destination);
    sbq_bind_bool(st, 2, invalid);
    if (execute(st, err) != 0) goto rollback;
    if (sqlite3_changes(db)) {
        if (sbq_exec(db, "DELETE FROM alert_outbox", err) != 0) goto rollback;
        if (enabled && sbq_exec(db, "INSERT INTO alert_outbox(alert_id,phase,occurred_at) "
                "SELECT id,'opened',opened_at FROM observability_alerts WHERE resolved_at IS NULL ORDER BY id", err) != 0)
            goto rollback;
    }
    if (sbq_commit(db, err) != 0) goto rollback;
    rc = 0;
    goto done;
rollback:
    sbq_rollback(db);
done:
    sb_database_unlock(database);
    free(destination);
    return rc;
}

sbj *sb_alert_status(sb_database *database, sb_err *err) {
    sbj *out = NULL;
    sb_database_lock(database);
    sqlite3_stmt *st = sbq_prepare(sb_database_handle(database),
        "SELECT destination<>'',invalid,last_attempt,last_success,last_status,failures,retry_at,"
        "(SELECT COUNT(*) FROM alert_outbox) FROM alert_delivery WHERE id=1", err);
    if (st && sbq_step_row(st, err) == 1) {
        out = sbj_object();
        sbj_set_bool(out, "enabled", sbq_int(st, 0) != 0);
        sbj_set_bool(out, "invalid", sbq_int(st, 1) != 0);
        const char *keys[] = {"last_attempt", "last_success", "last_status", "failures", "retry_at", "pending"};
        for (int i = 0; i < 6; i++) sbj_set_int(out, keys[i], sbq_int(st, i+2));
    }
    sqlite3_finalize(st);
    sb_database_unlock(database);
    return out;
}

static sbj *pending(sb_database *database, const char *destination, int64_t now, int64_t *seq, sb_err *err) {
    sbj *events = NULL;
    sb_database_lock(database);
    sqlite3_stmt *st = sbq_prepare(sb_database_handle(database),
        "SELECT q.seq,q.alert_id,q.phase,q.occurred_at,a.kind FROM alert_outbox q "
        "JOIN observability_alerts a ON a.id=q.alert_id "
        "WHERE EXISTS(SELECT 1 FROM alert_delivery WHERE id=1 AND destination=? AND retry_at<=?) "
        "ORDER BY q.seq LIMIT 100", err);
    if (!st) goto done;
    sbq_bind_text(st, 1, destination);
    sbq_bind_int(st, 2, now);
    events = sbj_array();
    int row;
    while ((row = sbq_step_row(st, err)) == 1) {
        *seq = sbq_int(st, 0);
        sbj *event = sbj_object();
        sbj_set_int(event, "seq", *seq);
        sbj_set_int(event, "alert_id", sbq_int(st, 1));
        sbj_set(event, "phase", sbq_json_text(st, 2));
        sbj_set_int(event, "occurred_at", sbq_int(st, 3));
        sbj_set(event, "kind", sbq_json_text(st, 4));
        sbj_arr_push(events, event);
    }
    if (row < 0) { sbj_free(events); events = NULL; }
    sqlite3_finalize(st);
done:
    sb_database_unlock(database);
    return events;
}

static int record(sb_database *database, const char *destination, int64_t now, int64_t seq,
                  long status, sb_err *err) {
    bool ok = status >= 200 && status < 300;
    int rc = -1;
    sb_database_lock(database);
    sqlite3 *db = sb_database_handle(database);
    if (sbq_begin(db, err) != 0) goto done;
    sqlite3_stmt *st = sbq_prepare(db,
        "UPDATE alert_delivery SET last_attempt=?1,last_status=?2,"
        "last_success=CASE WHEN ?3 THEN ?1 ELSE last_success END,"
        "failures=CASE WHEN ?3 THEN 0 ELSE failures+1 END,"
        "retry_at=CASE WHEN ?3 THEN 0 ELSE ?1+MIN(900,30 << MIN(failures,5)) END "
        "WHERE id=1 AND destination=?4", err);
    if (!st) goto rollback;
    sbq_bind_int(st, 1, now);
    sbq_bind_int(st, 2, status);
    sbq_bind_bool(st, 3, ok);
    sbq_bind_text(st, 4, destination);
    if (execute(st, err) != 0) goto rollback;
    if (ok && sqlite3_changes(db)) {
        st = sbq_prepare(db, "DELETE FROM alert_outbox WHERE seq<=?", err);
        if (!st) goto rollback;
        sbq_bind_int(st, 1, seq);
        if (execute(st, err) != 0) goto rollback;
    }
    if (sbq_commit(db, err) != 0) goto rollback;
    rc = 0;
    goto done;
rollback:
    sbq_rollback(db);
done:
    sb_database_unlock(database);
    return rc;
}

int sb_alert_dispatch(sb_database *database, const sb_alert_sink *sink, int64_t now, sb_err *err) {
    if (!valid(sink)) return 0;
    char *destination = sb_sha256_hex(sink->url, strlen(sink->url));
    int64_t seq = 0;
    sbj *events = pending(database, destination, now, &seq, err);
    if (!events || !seq) {
        int rc = events ? 0 : -1;
        sbj_free(events);
        free(destination);
        return rc;
    }
    sbj *payload = sbj_object();
    sbj_set_int(payload, "version", 1);
    sbj_set_int(payload, "sent_at", now);
    sbj_set(payload, "events", events);
    char *body = sbj_dump(payload, -1);
    sbj_free(payload);
    const char *headers[] = {"Content-Type: application/json", NULL, NULL};
    sb_buf signature = {0};
    if (!sb_str_empty(sink->secret)) {
        unsigned char mac[32];
        sb_hmac_sha256(sink->secret, strlen(sink->secret), body, strlen(body), mac);
        char *hex = sb_hex_encode(mac, sizeof mac);
        sb_buf_printf(&signature, "X-SB-Easy-Signature: sha256=%s", hex);
        free(hex);
        headers[1] = signature.p;
    }
    sb_http_request request = {.method="POST", .url=sink->url, .headers=headers,
        .body=body, .body_len=strlen(body), .timeout_ms=5000, .max_body_bytes=65536};
    sb_http_response response = {0};
    long status = sink->send(&request, &response, NULL) == 0 ? response.status : 0;
    sb_http_response_free(&response);
    sb_buf_free(&signature);
    free(body);
    int rc = record(database, destination, now, seq, status, err);
    free(destination);
    return rc;
}
