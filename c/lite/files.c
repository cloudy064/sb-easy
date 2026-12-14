#include "lite.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

int64_t lite_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void lite_pause(int ms) {
    struct timespec ts = {ms / 1000, (ms % 1000) * 1000000L};
    nanosleep(&ts, NULL);
}

/* Callers supply fixed public summaries only. No raw HTTP or engine errors. */
void lite_log(const char* message) {
    struct stat st;
    if (!lstat("events.log", &st) && st.st_size >= 510 * 1024)
        rename("events.log", "events.previous.log");
    int fd = open("events.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW,
                  0600);
    if (fd >= 0) {
        dprintf(fd, "%lld %s\n", (long long)time(NULL), message);
        close(fd);
    }
    fprintf(stderr, "sb-easy-lite: %s\n", message);
}

char* lite_read(const char* path, size_t limit, size_t* length) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
        (uint64_t)st.st_size > limit) {
        close(fd);
        return NULL;
    }
    size_t n = (size_t)st.st_size;
    char* data = sb_xmalloc(n + 1);
    for (size_t pos = 0; pos < n;) {
        ssize_t count = read(fd, data + pos, n - pos);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            free(data);
            close(fd);
            return NULL;
        }
        pos += (size_t)count;
    }
    close(fd);
    data[n] = 0;
    if (length)
        *length = n;
    return data;
}

sbj* lite_json(const char* path, size_t limit) {
    size_t len = 0;
    char* text = lite_read(path, limit, &len);
    if (!text)
        return NULL;
    sbj* value = sbj_parse_strict(text, len, NULL, 0);
    free(text);
    if (sbj_is_object(value))
        return value;
    sbj_free(value);
    return NULL;
}

/* State filenames are constant and relative to a private, locked directory. */
int lite_write(const char* path, const void* data, size_t length, mode_t mode) {
    char* tmp = sb_asprintf("%s.tmp.XXXXXX", path);
    int fd = mkstemp(tmp);
    int rc = -1;
    if (fd < 0)
        goto done;
    for (size_t pos = 0; pos < length;) {
        ssize_t written = write(fd, (const char*)data + pos, length - pos);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            goto done;
        pos += (size_t)written;
    }
    if (fchmod(fd, mode) || fsync(fd))
        goto done;
    int result = close(fd);
    fd = -1;
    if (result || rename(tmp, path))
        goto done;
    int dir = open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir >= 0) {
        rc = fsync(dir);
        close(dir);
    }
done:
    if (fd >= 0)
        close(fd);
    if (rc)
        unlink(tmp);
    free(tmp);
    return rc;
}

int lite_save(const char* path, const sbj* value) {
    char* text = sbj_dump(value, -1);
    int rc = lite_write(path, text, strlen(text), 0600);
    free(text);
    return rc;
}

bool lite_clean(const char* text) {
    if (!text || !*text)
        return false;
    for (const unsigned char* p = (const unsigned char*)text; *p; ++p)
        if (*p <= 32 || *p == 127)
            return false;
    return true;
}

/* Only explicit loopback URLs may use cleartext, for isolated deployments
 * and tests. Never follow a server-supplied redirect or enrollment origin. */
bool lite_url(const char* url) {
    /* CURLU_DISALLOW_USER rejects credentials in the authority. The managed
     * rule CDN uses an @revision suffix in its path, which is valid. */
    if (!lite_clean(url) || strlen(url) > 1024 || strpbrk(url, "?#\\") ||
        !(sb_starts_with(url, "https://") || sb_starts_with(url, "http://127.0.0.1:") ||
          sb_starts_with(url, "http://[::1]:")))
        return false;
    CURLU* u = curl_url();
    char* host = NULL;
    bool ok = u && !curl_url_set(u, CURLUPART_URL, url, CURLU_DISALLOW_USER) &&
              !curl_url_get(u, CURLUPART_HOST, &host, 0) && *host &&
              (sb_starts_with(url, "https://") || !strcmp(host, "127.0.0.1") ||
               !strcmp(host, "[::1]"));
    curl_free(host);
    curl_url_cleanup(u);
    return ok;
}

static bool lan_address(const char* str) {
    struct in_addr addr;
    if (inet_pton(AF_INET, str, &addr) != 1)
        return false;
    uint32_t ip = ntohl(addr.s_addr);
    return (ip >> 24) == 10 || (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8;
}

int lite_load_options(lite_options* opt) {
    struct stat st;
    sbj* doc = lstat("options.json", &st) && errno == ENOENT
                   ? sbj_object()
                   : lite_json("options.json", 8192);
    opt->document = doc;
    if (!doc)
        return -1;
    const char* key;
    const sbj* v;
    SBJ_OBJ_FOREACH(doc, i, key, v) {
        if (strlen(key) != doc->v.obj.key_lens[i])
            return -1;
        if (!strcmp(key, "interval") || !strcmp(key, "port")) {
            if (!sbj_is_integer(v))
                return -1;
        } else if (!strcmp(key, "interfaces")) {
            if (!sbj_is_array(v))
                return -1;
        } else if (!strcmp(key, "fail_open")) {
            if (!sbj_is_bool(v))
                return -1;
        } else {
            if (strcmp(key, "ingress") && strcmp(key, "listen") &&
                strcmp(key, "username") && strcmp(key, "password") &&
                strcmp(key, "model") && strcmp(key, "probe_url") &&
                strcmp(key, "update_base"))
                return -1;
            if (!sbj_is_string(v) || !v->v.str.len ||
                strlen(v->v.str.ptr) != v->v.str.len)
                return -1;
        }
    }
    opt->bundle = getenv("SB_LITE_BUNDLE");
    opt->engine = getenv("SB_LITE_ENGINE");
    opt->ingress = sbj_get_str(doc, "ingress", "mixed");
    if (strcmp(opt->ingress, "mixed") && strcmp(opt->ingress, "tun") &&
        strcmp(opt->ingress, "tproxy"))
        return -1;
    opt->model = sbj_get_str(doc, "model", "Lite");
    int64_t interval = sbj_get_int(doc, "interval", 60),
            port = sbj_get_int(doc, "port", 17890);
    if (interval < 2 || interval > 120 || port < 1024 || port > 65535 ||
        port == 17891 || strlen(opt->model) > 96)
        return -1;
    opt->interval = (int)interval;
    opt->port = (int)port;
    opt->probe = sbj_get_str(doc, "probe_url", NULL);
    opt->updates = sbj_get_str(doc, "update_base", NULL);
    if ((opt->probe && !lite_url(opt->probe)) ||
        (opt->updates && !lite_url(opt->updates)))
        return -1;
    opt->fail_open = sbj_get_bool(doc, "fail_open", false);
    opt->listen = sbj_get_str(doc, "listen", "127.0.0.1");
    const char *user = sbj_get_str(doc, "username", NULL),
               *pass = sbj_get_str(doc, "password", NULL);
    if (strcmp(opt->listen, "127.0.0.1")) {
        if (!lan_address(opt->listen) || !lite_clean(user) || strchr(user, ':') ||
            !pass || strlen(pass) < 12 || strlen(user) > 128 || strlen(pass) > 128)
            return -1;
    } else if (user || pass)
        return -1;
    const sbj* ifs = sbj_get(doc, "interfaces");
    if (sbj_arr_len(ifs) > LITE_MAX_INTERFACES ||
        (!strcmp(opt->ingress, "mixed") && sbj_arr_len(ifs)) ||
        (strcmp(opt->ingress, "mixed") && !sbj_arr_len(ifs)))
        return -1;
    SBJ_ARR_FOREACH(ifs, i, v) {
        const char* name = sbj_as_str(v, NULL);
        if (!name || !*name || strlen(name) != v->v.str.len ||
            strlen(name) >= IF_NAMESIZE || !isalpha((unsigned char)name[0]) ||
            !strcmp(name, "lo") || !strcmp(name, "sblite0") ||
            strspn(
                name,
                "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") !=
                strlen(name))
            return -1;
        for (size_t j = 0; j < i; ++j)
            if (!strcmp(name, opt->interfaces[j]))
                return -1;
        opt->interfaces[i] = name;
    }
    return 0;
}
