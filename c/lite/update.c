#include "lite.h"

#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <mbedtls/pk.h>
#include <mbedtls/sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The factory launcher is installed with the module. Remote releases can
 * replace the worker, engine or both. They never replace the launcher, local
 * trust anchor, network script or credentials. The launcher alone commits. */
static const char* const parts[] = {"agent", "core"};
static const char* const names[] = {"sb-easy-lite", "sing-box"};
static const char* const digests[] = {"agent_sha256", "core_sha256"};

static int64_t number(const sbj* obj, const char* key) {
    const sbj* v = sbj_get(obj, key);
    return sbj_is_integer(v) ? sbj_as_int(v, -1) : -1;
}

static bool valid_slot(const sbj* slot) {
    int64_t seq = number(slot, "sequence");
    return seq >= 0 && seq <= 2147483647 && number(slot, "agent") >= 0 &&
           number(slot, "agent") <= seq && number(slot, "core") >= 0 &&
           number(slot, "core") <= seq;
}

sbj* lite_slots(void) {
    struct stat st;
    if (lstat("slots.json", &st) && errno == ENOENT)
        return sbj_parse_cstr("{\"active\":{\"sequence\":0,\"agent\":0,\"core\":0},"
                              "\"highest\":0,\"phase\":\"factory\"}");
    sbj* slots = lite_json("slots.json", 4096);
    if (!valid_slot(sbj_get(slots, "active")) ||
        number(slots, "highest") < number(sbj_get(slots, "active"), "sequence") ||
        (sbj_get(slots, "pending") && !valid_slot(sbj_get(slots, "pending"))) ||
        (sbj_get(slots, "previous") && !valid_slot(sbj_get(slots, "previous")))) {
        sbj_free(slots);
        return NULL;
    }
    return slots;
}

static char* component(const char* bundle, const sbj* slot, int part) {
    int64_t n = number(slot, parts[part]);
    return n ? sb_asprintf("./%s-%lld", parts[part], (long long)n)
             : sb_asprintf("%s/%s", bundle, names[part]);
}

/* A signed image was checked on download. Recheck the installed bytes on
 * each cold start as flash damage may occur after a successful trial. */
static bool installed(const sbj* slot) {
    if (!valid_slot(slot))
        return false;
    for (int i = 0; i < 2; i++) {
        if (!number(slot, parts[i]))
            continue;
        char* name = component("", slot, i);
        int fd = open(name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
        free(name);
        if (fd < 0)
            return false;
        struct stat st;
        mbedtls_sha256_context ctx;
        mbedtls_sha256_init(&ctx);
        bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                  (st.st_mode & 0177) == 0100 && st.st_size > 0 &&
                  st.st_size <= (i ? 48 : 6) * 1024 * 1024 &&
                  !mbedtls_sha256_starts(&ctx, 0);
        unsigned char buffer[16384], digest[32];
        while (ok) {
            ssize_t n = read(fd, buffer, sizeof buffer);
            if (n < 0 && errno == EINTR)
                continue;
            if (!n)
                break;
            ok = n > 0 && !mbedtls_sha256_update(&ctx, buffer, (size_t)n);
        }
        if (ok)
            ok = !mbedtls_sha256_finish(&ctx, digest);
        close(fd);
        mbedtls_sha256_free(&ctx);
        if (!ok)
            return false;
        char* hex = sb_hex_encode(digest, 32);
        ok = sbj_string_is(sbj_get(slot, digests[i]), hex);
        free(hex);
        if (!ok)
            return false;
    }
    return true;
}

/* Never remove a file shared by a partial update and its rollback slot. */
static void prune(const sbj* old, const sbj* slots) {
    if (!valid_slot(old))
        return;
    for (int i = 0; i < 2; i++) {
        int64_t n = number(old, parts[i]);
        if (!n || n == number(sbj_get(slots, "active"), parts[i]) ||
            n == number(sbj_get(slots, "previous"), parts[i]))
            continue;
        char* file = component("", old, i);
        unlink(file);
        free(file);
    }
}

static int finish(sbj* slots, bool commit) {
    sbj* candidate = sbj_take(slots, "pending");
    sbj* obsolete = candidate;
    if (commit) {
        obsolete = sbj_take(slots, "previous");
        sbj_set(slots, "previous", sbj_take(slots, "active"));
        sbj_set(slots, "active", candidate);
    }
    sbj_set_str(slots, "phase", commit ? "committed" : "reverted");
    int rc = lite_save("slots.json", slots);
    if (!rc)
        prune(obsolete, slots);
    sbj_free(obsolete);
    unlink("trial.ok");
    return rc;
}

int lite_rollback(void) {
    sbj* slots = lite_slots();
    int rc = 1;
    if (sbj_get(slots, "pending"))
        rc = finish(slots, false);
    else if (sbj_get(slots, "previous")) {
        sbj* old = sbj_take(slots, "active");
        sbj_set(slots, "active", sbj_take(slots, "previous"));
        sbj_set_str(slots, "phase", "reverted");
        rc = lite_save("slots.json", slots);
        if (!rc)
            prune(old, slots);
        sbj_free(old);
    }
    sbj_free(slots);
    return rc;
}

static bool verified(const sb_http_response* body, const sb_http_response* sig) {
    size_t length;
    char* pub = lite_read("update.pem", 4096, &length);
    if (!pub)
        return false;
    mbedtls_pk_context pk;
    mbedtls_pk_init(&pk);
    unsigned char hash[32];
    bool ok =
        !mbedtls_pk_parse_public_key(&pk, (unsigned char*)pub, length + 1) &&
        mbedtls_pk_can_do(&pk, MBEDTLS_PK_ECDSA) && mbedtls_pk_get_bitlen(&pk) == 256 &&
        !mbedtls_sha256((const unsigned char*)body->body, body->body_len, hash, 0) &&
        !mbedtls_pk_verify(&pk, MBEDTLS_MD_SHA256, hash, sizeof hash,
                           (const unsigned char*)sig->body, sig->body_len);
    mbedtls_pk_free(&pk);
    free(pub);
    return ok;
}

typedef struct {
    mbedtls_sha256_context digest;
    int fd;
    size_t remaining;
} download;

static size_t append(void* ptr, size_t size, size_t count, void* opaque) {
    download* d = opaque;
    size_t n = size * count;
    if (lite_stop || n > d->remaining || mbedtls_sha256_update(&d->digest, ptr, n))
        return 0;
    for (size_t pos = 0; pos < n;) {
        ssize_t written = write(d->fd, (const char*)ptr + pos, n - pos);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return 0;
        pos += (size_t)written;
    }
    d->remaining -= n;
    return n;
}

/* Stream to disk with an exact length bound. OTA requests never carry the
 * device's bearer token, even if the update server is the control plane. */
static bool fetch_part(const char* base, int part, const sbj* desc, const char* dest) {
    int64_t length = number(desc, "size");
    if (length <= 0 || length > (part ? 48 : 6) * 1024 * 1024)
        return false;
    char* url = sb_asprintf("%s/%s", base, names[part]);
    CURL* curl = curl_easy_init();
    download d = {.fd = -1, .remaining = (size_t)length};
    mbedtls_sha256_init(&d.digest);
    bool ok = false;
    if (!curl || mbedtls_sha256_starts(&d.digest, 0))
        goto done;
    d.fd = open("release.tmp", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                0600);
    if (d.fd < 0)
        goto done;
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "https,http");
    curl_easy_setopt(curl, CURLOPT_CAINFO, getenv("SB_LITE_CA"));
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 180L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_MAXFILESIZE_LARGE, (curl_off_t)length);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, append);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &d);
    long status = 0;
    unsigned char digest[32];
    if (curl_easy_perform(curl) != CURLE_OK ||
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status) || status != 200 ||
        d.remaining || mbedtls_sha256_finish(&d.digest, digest))
        goto done;
    char* hex = sb_hex_encode(digest, 32);
    ok = sbj_string_is(sbj_get(desc, "sha256"), hex);
    free(hex);
    if (ok)
        ok = !fchmod(d.fd, 0700) && !fsync(d.fd);
    if (close(d.fd))
        ok = false;
    d.fd = -1;
    if (ok)
        ok = !rename("release.tmp", dest);
done:
    if (d.fd >= 0)
        close(d.fd);
    unlink("release.tmp");
    mbedtls_sha256_free(&d.digest);
    curl_easy_cleanup(curl);
    free(url);
    return ok;
}

static bool fetch_meta(const char* base, const char* name, sb_http_response* out) {
    char* url = sb_asprintf("%s/%s", base, name);
    sb_http_request req = {
        .method = "GET", .url = url, .timeout_ms = 10000, .max_body_bytes = 4096};
    int rc = sb_http_perform(&req, out, NULL);
    free(url);
    return !rc && out->status == 200;
}

int lite_stage(const lite_options* opt, int64_t sequence) {
    if (!opt->updates || sequence < 1 || sequence > 2147483647 ||
        access("update.pem", R_OK))
        return 1;
    sbj* slots = lite_slots();
    if (!slots || number(slots, "highest") >= sequence || sbj_get(slots, "pending")) {
        sbj_free(slots);
        return 1;
    }
    sbj *candidate = sbj_clone(sbj_get(slots, "active")), *manifest = NULL;
    sbj_set_int(candidate, "sequence", sequence);
    char* base =
        sb_asprintf("%s/%s/%lld", opt->updates, LITE_TARGET, (long long)sequence);
    sb_http_response body = {0}, sig = {0};
    int rc = 1;
    if (!fetch_meta(base, "manifest.json", &body) ||
        !fetch_meta(base, "manifest.sig", &sig) || !verified(&body, &sig))
        goto done;
    manifest = sbj_parse_strict(body.body, body.body_len, NULL, 0);
    if (!sbj_string_is(sbj_get(manifest, "format"), "sb-easy-lite-v1") ||
        !sbj_string_is(sbj_get(manifest, "target"), LITE_TARGET) ||
        number(manifest, "sequence") != sequence ||
        number(manifest, "expires") <= time(NULL) ||
        (!sbj_get(manifest, "agent") && !sbj_get(manifest, "core")))
        goto done;
    for (int i = 0; i < 2; i++) {
        const sbj* part = sbj_get(manifest, parts[i]);
        if (!part)
            continue;
        sbj_set_int(candidate, parts[i], sequence);
        char* file = component(opt->bundle, candidate, i);
        bool ok = fetch_part(base, i, part, file);
        free(file);
        if (!ok)
            goto done;
        sbj_set(candidate, digests[i], sbj_clone(sbj_get(part, "sha256")));
    }
    if (number(manifest, "expires") <= time(NULL))
        goto done;
    sbj_set_int(slots, "highest", sequence);
    sbj_set(slots, "pending", sbj_clone(candidate));
    sbj_set_str(slots, "phase", "staged");
    rc = lite_save("slots.json", slots);
done:
    if (rc)
        prune(candidate, slots);
    sb_http_response_free(&body);
    sb_http_response_free(&sig);
    sbj_free(slots);
    sbj_free(candidate);
    sbj_free(manifest);
    free(base);
    return rc;
}

static int monitor(pid_t child, sbj* slots, bool trial) {
    int64_t deadline = lite_now_ms() + 90000;
    int64_t ready = 0;
    int rc = -1;
    while (!lite_stop) {
        if (lite_refresh) {
            lite_refresh = 0;
            kill(child, SIGUSR1);
        }
        int status;
        pid_t got = waitpid(child, &status, WNOHANG);
        if (got == child) {
            if (WIFEXITED(status))
                rc = WEXITSTATUS(status);
            child = -1;
            break;
        }
        if (got < 0 && errno != EINTR)
            break;
        if (trial) {
            if (lite_now_ms() > deadline)
                break;
            if (!ready && !access("trial.ok", F_OK))
                ready = lite_now_ms();
            if (ready && lite_now_ms() - ready >= 5000) {
                if (finish(slots, true)) {
                    rc = LITE_INVALID;
                    break;
                }
                trial = false;
                lite_log("Update committed after probation");
            }
        }
        lite_pause(trial ? 100 : 500);
    }
    if (child > 0) {
        kill(child, SIGTERM);
        for (int i = 0; i < 120; ++i) {
            pid_t got = waitpid(child, NULL, WNOHANG);
            if (got == child || (got < 0 && errno == ECHILD)) {
                child = -1;
                break;
            }
            lite_pause(100);
        }
        if (child > 0)
            lite_terminate(child);
    }
    if (trial) {
        lite_log("Trial failed; restoring confirmed release");
        if (rc == LITE_INVALID && !sbj_get(slots, "pending"))
            return LITE_INVALID;
        if (finish(slots, false))
            return LITE_INVALID;
        return LITE_STAGED;
    }
    return rc;
}

int lite_supervise(const char* bundle) {
    int rc = 0, failures = 0;
    while (!lite_stop) {
        sbj* slots = lite_slots();
        if (!slots) {
            lite_log("Invalid release state");
            rc = LITE_INVALID;
            break;
        }
        bool trial = sbj_get(slots, "pending") != NULL;
        if (trial && (!sbj_string_is(sbj_get(slots, "phase"), "staged") ||
                      !installed(sbj_get(slots, "pending")))) {
            /* Interrupted trial or power loss. Never boot-loop a candidate. */
            if (finish(slots, false)) {
                sbj_free(slots);
                rc = 1;
                break;
            }
            trial = false;
        }
        if (!trial && !installed(sbj_get(slots, "active"))) {
            lite_log("Installed component damaged, restoring previous release");
            sbj *old = sbj_take(slots, "active"),
                *previous = sbj_take(slots, "previous");
            if (!previous)
                previous = sbj_parse_cstr("{\"sequence\":0,\"agent\":0,\"core\":0}");
            sbj_set(slots, "active", previous);
            sbj_set_str(slots, "phase", "reverted");
            rc = lite_save("slots.json", slots);
            if (!rc)
                prune(old, slots);
            sbj_free(old);
            sbj_free(slots);
            if (rc)
                break;
            continue;
        }
        if (trial) {
            unlink("trial.ok");
            sbj_set_str(slots, "phase", "trial");
            if (lite_save("slots.json", slots)) {
                sbj_free(slots);
                rc = 1;
                break;
            }
        }
        sbj* slot = sbj_get(slots, trial ? "pending" : "active");
        char *worker = component(bundle, slot, 0), *engine = component(bundle, slot, 1);
        pid_t parent = getpid(), pid = fork();
        if (!pid) {
            lite_child(parent);
            if (setenv("SB_LITE_ENGINE", engine, 1))
                _exit(127);
            execl(worker, "sb-easy-lite", trial ? "trial" : "worker", (char*)NULL);
            _exit(127);
        }
        free(worker);
        free(engine);
        int64_t since = lite_now_ms();
        rc = pid < 0 ? 1 : monitor(pid, slots, trial);
        sbj_free(slots);
        if (lite_stop) {
            rc = 0;
            break;
        }
        if (rc == LITE_STAGED) {
            failures = 0;
            continue;
        }
        if (rc == LITE_INVALID)
            break;
        if (lite_now_ms() - since > 60000)
            failures = 0;
        if (++failures > 4) {
            lite_log("Worker restart limit reached");
            rc = 1;
            break;
        }
        lite_pause(500 * failures);
    }
    lite_options fallback = {.bundle = bundle, .ingress = "mixed"};
    if (lite_net(&fallback, "down"))
        rc = 1;
    return rc;
}
