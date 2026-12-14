#include "lite.h"

#include <errno.h>
#include <mbedtls/sha256.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

typedef struct {
    const lite_options* opt;
    sb_agent_client* client;
    sbj *identity, *confirmed, *runtime;
    lite_core core;
    const char *failure, *update_error;
    int64_t started, sample_at, up, down, next_start, next_update, next_check;
    int64_t requested_release, retry_at;
    char rejected[67];
    const char* rejection;
    int restarts, errors;
    pid_t downloader;
    bool trial;
} worker;

static void event(worker* w, const char* failure) {
    if (!sb_streq(w->failure, failure))
        lite_log(failure ? failure : "Recovered");
    w->failure = failure;
}

static bool valid_text(const sbj* o, const char* key) {
    const sbj* value = sbj_get(o, key);
    return sbj_is_string(value) && value->v.str.len <= 2048 &&
           strlen(value->v.str.ptr) == value->v.str.len && lite_clean(value->v.str.ptr);
}

static bool enrolled(const sbj* id) {
    return valid_text(id, "token") && valid_text(id, "host_id") &&
           valid_text(id, "server") && lite_url(sbj_get_str(id, "server", NULL));
}

/* New enrollment is deliberately explicit. An accidentally copied bootstrap
 * must never take over an already enrolled gateway. */
static sbj* enroll(const lite_options* opt) {
    struct stat st;
    if (!lstat("device.json", &st) || errno != ENOENT)
        return NULL;
    sbj* bootstrap = lite_json("bootstrap.json", 8192);
    const char* server = sbj_get_str(bootstrap, "server", NULL);
    sbj* id = NULL;
    if (!valid_text(bootstrap, "server") || !lite_url(server) ||
        !valid_text(bootstrap, "code"))
        goto done;
    sbj* info = sbj_object();
    sbj_set_str(info, "platform", "lite");
    sbj_set_str(info, "architecture", LITE_TARGET);
    sbj_set_str(info, "os",
                sb_starts_with(LITE_TARGET, "android") ? "Android" : "Linux");
    sbj_set_str(info, "app_version", SB_EASY_VERSION);
    sbj_set_str(info, "agent_version", SB_EASY_VERSION);
    sbj_set_str(info, "core_version", LITE_CORE);
    sbj_set_str(info, "model", opt->model);
    sbj_set_bool(info, "supports_proxy_selection", true);
    sbj_set_bool(info, "interactive_client", false);
    sb_device_enrollment_options options = {.server = server,
                                            .code = sbj_get_str(bootstrap, "code", ""),
                                            .device = info,
                                            .timeout_ms = 7000};
    sb_device_credential cred = {0};
    sb_err err = {0};
    if (!sb_enroll_device(&options, &cred, &err)) {
        id = sbj_object();
        sbj_set_str(id, "server", server);
        sbj_set_str(id, "host_id", cred.host_id);
        sbj_set_str(id, "token", cred.token);
        if (!enrolled(id) || lite_save("device.json", id)) {
            sbj_free(id);
            id = NULL;
            lite_log("Cannot persist device identity");
        } else {
            unlink("bootstrap.json");
            lite_log("Device enrolled");
        }
    }
    sb_device_credential_free(&cred);
    sbj_free(info);
done:
    sbj_free(bootstrap);
    return id;
}

/* The center ETag includes server-only inputs. A separate local checksum
 * detects accidental corruption even when the cached JSON still parses. */
static char* checksum(const sbj* state) {
    char* text = sbj_dump(state, -1);
    unsigned char hash[32];
    int rc = mbedtls_sha256((const unsigned char*)text, strlen(text), hash, 0);
    free(text);
    return rc ? NULL : sb_hex_encode(hash, sizeof hash);
}

static bool valid_cache(const worker* w, sbj* state) {
    if (!sbj_is_object(state))
        return false;
    sbj* saved = sbj_take(state, "snapshot_sha256");
    char* actual = checksum(state);
    bool intact = actual && sbj_string_is(saved, actual);
    free(actual);
    if (saved)
        sbj_set(state, "snapshot_sha256", saved);
    const char* etag = sbj_get_str(state, "etag", "");
    return intact && strlen(etag) == 66 && *etag == '"' && etag[65] == '"' &&
           strspn(etag + 1, "0123456789abcdef") == 64 &&
           sbj_string_is(sbj_get(state, "etag"), etag) &&
           sbj_equal(sbj_get(state, "host_id"), sbj_get(w->identity, "host_id")) &&
           sbj_equal(sbj_get(state, "server"), sbj_get(w->identity, "server"));
}

static void reset_sample(worker* w) {
    w->up = w->down = 0;
    w->sample_at = lite_now_ms();
}

static int resume(worker* w) {
    lite_halt(&w->core);
    if (!w->runtime || lite_save("running.json", w->runtime) ||
        lite_start(w->opt, &w->core, "running.json")) {
        if (w->opt->fail_open)
            lite_net(w->opt, "down");
        return -1;
    }
    reset_sample(w);
    return 0;
}

/* The saved snapshot is a single atomic generation. Recompile on every boot
 * so a local listener or ingress change takes effect even while offline. */
static int restore(worker* w) {
    static const char* const files[] = {"confirmed.json", "previous.json"};
    for (int i = 0; i < 2 && !lite_stop; i++) {
        sbj* state = lite_json(files[i], LITE_MAX_STATE + 4096);
        if (!valid_cache(w, state)) {
            sbj_free(state);
            continue;
        }
        w->runtime = lite_compile(w->opt, state);
        if (!resume(w)) {
            w->confirmed = state;
            if (i)
                lite_log("Recovered previous configuration");
            return 0;
        }
        sbj_free(state);
        sbj_free(w->runtime);
        w->runtime = NULL;
        if (w->trial)
            break;
    }
    return -1;
}

static int apply(worker* w, sbj* state) {
    sbj_set(state, "host_id", sbj_clone(sbj_get(w->identity, "host_id")));
    sbj_set(state, "server", sbj_clone(sbj_get(w->identity, "server")));
    sbj* config = lite_compile(w->opt, state);
    bool changed = !w->core.pid || !sbj_equal(config, w->runtime);
    const char* failure = "Configuration rejected";
    if (!config)
        goto fail;
    char* hash = checksum(state);
    if (!hash)
        goto fail;
    sbj_set(state, "snapshot_sha256", sbj_str_take(hash));
    if (changed) {
        if (lite_save("candidate.json", config) ||
            lite_check(w->opt, "candidate.json") || lite_stop)
            goto fail;
        lite_halt(&w->core);
        failure = "New configuration failed health check";
        if (lite_start(w->opt, &w->core, "candidate.json") ||
            !lite_probe(w->opt, w->opt->probe) || lite_sample(&w->core, LITE_HEALTH_MS))
            goto revert;
        reset_sample(w);
    }
    failure = "Cannot persist configuration";
    if ((w->confirmed && lite_save("previous.json", w->confirmed)) ||
        lite_save("confirmed.json", state))
        goto revert;
    sbj_free(w->confirmed);
    w->confirmed = state;
    sbj_free(w->runtime);
    w->runtime = config;
    w->rejected[0] = 0;
    if (changed) {
        if (rename("candidate.json", "running.json"))
            lite_log("Cannot rename runtime copy");
        lite_log("Applied configuration");
    }
    return 0;
revert:
    if (changed && !lite_stop && resume(w))
        failure = "Cannot restore previous runtime";
fail:
    /* Do not repeatedly tear down the working service for an unchanged
     * revision which failed its health check. Still poll for corrections. */
    snprintf(w->rejected, sizeof w->rejected, "%s", sbj_get_str(state, "etag", ""));
    w->rejection = failure;
    w->retry_at = lite_now_ms() + 60000;
    unlink("candidate.json");
    sbj_free(config);
    sbj_free(state);
    event(w, failure);
    return -1;
}

static long rss(pid_t pid) {
    if (pid <= 0)
        return 0;
    char path[96], line[256];
    snprintf(path, sizeof path, "/proc/%ld/status", (long)pid);
    FILE* f = fopen(path, "r");
    if (!f)
        return 0;
    long size = 0;
    while (fgets(line, sizeof line, f))
        if (sscanf(line, "VmRSS: %ld kB", &size) == 1)
            break;
    fclose(f);
    return size;
}

static sbj* summary(worker* w) {
    sbj* info = sbj_object();
    sbj_set_str(info, "mode", lite_mode(w->confirmed));
    sbj_set_str(info, "ingress", w->opt->ingress);
    sbj_set_str(info, "target", LITE_TARGET);
    sbj_set_str(info, "node", sbj_get_str(w->core.stats, "node", ""));
    sbj_set_int(info, "uptime", (lite_now_ms() - w->started) / 1000);
    sbj_set_int(info, "rss_kib", rss(getpid()) + rss(w->core.pid) + rss(getppid()));
    sbj_set_int(info, "restarts", w->restarts);
    sbj_set_str(info, "network",
                w->core.pid ? "active" : (w->opt->fail_open ? "bypass" : "inactive"));
    sbj* slots = lite_slots();
    sbj_set_int(info, "sequence", sbj_get_int(sbj_get(slots, "active"), "sequence", 0));
    sbj_set_str(info, "update",
                w->update_error ? w->update_error
                : w->downloader ? "downloading"
                                : sbj_get_str(slots, "phase", "invalid"));
    sbj_free(slots);
    FILE* temp = fopen("/sys/class/thermal/thermal_zone0/temp", "r");
    if (temp) {
        long value = 0;
        if (fscanf(temp, "%ld", &value) == 1 && value >= 1000 && value <= 150000)
            sbj_set_int(info, "temperature_mc", value);
        fclose(temp);
    }
    return info;
}

static bool report(worker* w, bool online) {
    const char* tag = sbj_get_str(w->confirmed, "etag", NULL);
    const char* core_version = sbj_get_str(w->core.stats, "version", LITE_CORE);
    sbj* body = sbj_object();
    sbj_set_str(body, "app_version", SB_EASY_VERSION);
    sbj_set_str(body, "singbox_version", core_version);
    sbj_set_bool(body, "singbox_running", w->core.pid > 0);
    sbj_set(body, "config_etag", sbj_str(tag));
    sbj_set(body, "last_error", sbj_str(w->failure));
    sbj_set(body, "capabilities", sbj_array());
    sbj* telemetry = sbj_object();
    int64_t up = sbj_get_int(w->core.stats, "up_total", 0),
            down = sbj_get_int(w->core.stats, "down_total", 0);
    int64_t now = lite_now_ms(), delta = now - w->sample_at;
    sbj_set_int(telemetry, "up_total", up);
    sbj_set_int(telemetry, "down_total", down);
    sbj_set_int(telemetry, "conn_count", sbj_get_int(w->core.stats, "conn_count", 0));
    sbj_set_int(telemetry, "up",
                delta > 0 && up > w->up ? (up - w->up) * 1000 / delta : 0);
    sbj_set_int(telemetry, "down",
                delta > 0 && down > w->down ? (down - w->down) * 1000 / delta : 0);
    w->up = up;
    w->down = down;
    w->sample_at = now;
    sbj_set(telemetry, "lite", summary(w));
    sb_err err = {0};
    bool delivered =
        online && !lite_stop && !sb_agent_client_report_device(w->client, body, &err);
    if (delivered && !lite_stop)
        sb_agent_client_report_telemetry(w->client, telemetry, &err);
    sbj_set_bool(body, "running", w->core.pid > 0);
    sbj_set_bool(body, "center_reachable", delivered);
    sbj_set_int(body, "core_pid", w->core.pid);
    sbj_set_int(body, "observed_at", sb_unix_now());
    sbj_set(body, "telemetry", telemetry);
    if (lite_save("status.json", body))
        lite_log("Cannot write status");
    sbj_free(body);
    return delivered;
}

static void commands(worker* w, bool applied) {
    sb_agent_command_vec list = {0};
    sb_err err = {0};
    if (sb_agent_client_pending_commands(w->client, &list, &err))
        return;
    for (size_t i = 0; i < list.len && !lite_stop; i++) {
        const sb_agent_command* cmd = &list.items[i];
        if (strlen(cmd->id) != 36 || strspn(cmd->id, "0123456789abcdefABCDEF-") != 36)
            continue;
        bool restart = !strcmp(cmd->command, "restart");
        bool ok = applied && w->runtime && (restart || !strcmp(cmd->command, "reload"));
        if (ok && restart) {
            w->restarts++;
            ok = !resume(w);
        }
        if (ok)
            ok = !lite_sample(&w->core, LITE_HEALTH_MS);
        if (!ok)
            event(w, "Command failed");
        sb_agent_client_acknowledge_command(w->client, cmd->id, ok,
                                            ok ? "applied" : "not applied", &err);
    }
    sb_agent_command_vec_free(&list);
}

static void schedule_update(worker* w) {
    const sbj *settings = sbj_get(w->confirmed, "agent_settings"),
              *lite = sbj_get(settings, "lite");
    int64_t n = sbj_get_int(lite, "release", 0);
    if (n != w->requested_release) {
        w->next_update = 0;
        w->requested_release = n;
        w->update_error = NULL;
    }
    if (!sbj_get(lite, "release")) {
        w->update_error = NULL;
        return;
    }
    if (!sbj_is_integer(sbj_get(lite, "release")) || n < 1 || n > 2147483647) {
        w->update_error = "invalid";
        return;
    }
    sbj* slots = lite_slots();
    bool next = slots && n > sbj_get_int(slots, "highest", 0);
    sbj_free(slots);
    if (!next || w->downloader)
        return;
    if (!w->opt->updates || access("update.pem", R_OK)) {
        w->update_error = "unprovisioned";
        return;
    }
    if (lite_now_ms() < w->next_update)
        return;
    w->next_update = lite_now_ms() + 300000;
    w->update_error = NULL;
    pid_t parent = getpid(), pid = fork();
    if (!pid) {
        lite_child(parent);
        if (w->core.control >= 0)
            close(w->core.control);
        _exit(lite_stage(w->opt, n) ? 1 : 0);
    }
    if (pid > 0)
        w->downloader = pid;
    else
        w->update_error = "failed";
}

static bool sync_once(worker* w) {
    sb_err err = {0};
    sbj* state = NULL;
    bool cooling = *w->rejected && lite_now_ms() < w->retry_at;
    const char* etag = cooling ? w->rejected : sbj_get_str(w->confirmed, "etag", NULL);
    if (sb_agent_client_poll_runtime(w->client, etag, &state, &err)) {
        event(w, "Center unavailable; using cache");
        report(w, false);
        return false;
    }
    bool ok;
    if (cooling && (!state || sbj_string_is(sbj_get(state, "etag"), w->rejected))) {
        sbj_free(state);
        event(w, w->rejection);
        ok = false;
    } else {
        ok = !state || !apply(w, state);
        if (ok)
            w->rejected[0] = 0;
    }
    if (ok && w->core.pid)
        event(w, NULL);
    if (!lite_stop && !w->trial)
        commands(w, ok);
    if (!w->core.pid) {
        if (ok)
            event(w, "Engine offline");
        ok = false;
    }
    if (ok && !w->trial && !lite_stop)
        schedule_update(w);
    return report(w, true) && ok;
}

static bool trial_ready(worker* w) {
    /* A candidate cannot change the known-good config or initiate another
     * update while the factory launcher is deciding whether to commit. */
    char* url = sb_asprintf("%s/api/health", sbj_get_str(w->identity, "server", ""));
    bool ok = w->core.pid && lite_probe(w->opt, w->opt->probe ? w->opt->probe : url) &&
              !lite_sample(&w->core, LITE_HEALTH_MS) && report(w, true);
    free(url);
    if (!ok || lite_write("trial.ok", "1", 1, 0600))
        return false;
    while (!lite_stop && !access("trial.ok", F_OK)) {
        lite_pause(400);
        if (lite_sample(&w->core, LITE_HEALTH_MS))
            return false;
    }
    w->trial = false;
    return !lite_stop;
}

static int loop(worker* w) {
    int64_t next = 0;
    while (!lite_stop) {
        int64_t now = lite_now_ms();
        if (w->downloader) {
            int status;
            if (waitpid(w->downloader, &status, WNOHANG) == w->downloader) {
                w->downloader = 0;
                if (WIFEXITED(status) && !WEXITSTATUS(status)) {
                    sbj* slots = lite_slots();
                    bool wanted = sbj_get_int(sbj_get(slots, "pending"), "sequence",
                                              -1) == w->requested_release;
                    sbj_free(slots);
                    if (wanted)
                        return LITE_STAGED;
                    if (lite_rollback())
                        return LITE_INVALID;
                    lite_log("Cancelled superseded release");
                } else {
                    w->update_error = "failed";
                    lite_log("Release verification or download failed");
                }
                next = 0;
            }
        }
        if (w->core.pid && now >= w->next_check) {
            w->next_check = now + 3000;
            if (lite_sample(&w->core, LITE_HEALTH_MS)) {
                event(w, "Engine unavailable");
                lite_halt(&w->core);
                if (w->opt->fail_open)
                    lite_net(w->opt, "down");
                next = 0;
            }
        }
        if (!w->core.pid && now >= w->next_start && !lite_stop &&
            (w->runtime || !access("confirmed.json", F_OK) ||
             !access("previous.json", F_OK))) {
            w->next_start = now + 5000;
            w->restarts++;
            if (!(w->runtime ? resume(w) : restore(w)))
                next = 0;
        }
        if (lite_refresh || now >= next) {
            lite_refresh = 0;
            if (w->core.pid && lite_net(w->opt, "check") && lite_net(w->opt, "up")) {
                lite_halt(&w->core);
                event(w, "Gateway setup failed");
            }
            bool ok = sync_once(w);
            if (ok)
                w->errors = 0;
            else if (w->errors < 6)
                w->errors++;
            int delay = w->opt->interval;
            if (!ok && delay > (1 << w->errors))
                delay = 1 << w->errors;
            next = lite_now_ms() + delay * 1000;
        }
        if (w->core.pid) {
            struct pollfd ctrl = {.fd = w->core.control, .events = POLLIN};
            if (poll(&ctrl, 1, 500) > 0)
                w->next_check = 0;
        } else
            lite_pause(500);
    }
    return 0;
}

int lite_worker(const lite_options* opt, bool trial) {
    worker w = {
        .opt = opt, .trial = trial, .started = lite_now_ms(), .core = {.control = -1}};
    int rc = 1;
    w.identity = lite_json("device.json", 8192);
    if (w.identity && !enrolled(w.identity)) {
        rc = LITE_INVALID;
        goto done;
    }
    while (!w.identity && !lite_stop && !trial) {
        w.identity = enroll(opt);
        if (w.identity)
            break;
        if (!access("device.json", F_OK)) {
            rc = LITE_INVALID;
            goto done;
        }
        event(&w, "Waiting for valid bootstrap.json and network");
        report(&w, false);
        lite_refresh = 0;
        for (int i = 0; i < 20 && !lite_stop && !lite_refresh; i++)
            lite_pause(500);
    }
    if (!w.identity || lite_stop)
        goto done;
    sb_agent_client_options options = {.server = sbj_get_str(w.identity, "server", ""),
                                       .token = sbj_get_str(w.identity, "token", ""),
                                       .timeout_ms = 5000};
    sb_err err = {0};
    w.client = sb_agent_client_new(&options, &err);
    if (!w.client) {
        rc = LITE_INVALID;
        goto done;
    }
    if (!restore(&w)) {
        lite_log("Started cached configuration");
        report(&w, false);
    }
    w.next_start = lite_now_ms() + 5000;
    if (trial && !trial_ready(&w))
        goto done;
    rc = loop(&w);
done:
    if (w.downloader)
        lite_terminate(w.downloader);
    lite_halt(&w.core);
    sb_agent_client_free(w.client);
    sbj_free(w.runtime);
    sbj_free(w.identity);
    sbj_free(w.confirmed);
    return rc;
}
