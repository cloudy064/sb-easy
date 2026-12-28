#include "sb/node_probe.h"
#include "sb/config_renderer.h"
#include "sb/node_dns.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static const char probe_url[] = "https://www.gstatic.com/generate_204";

/* Keep untrusted child output out of logs and API responses. Classify only
 * lookups of the node or its DNS dependencies, never the probe destination. */
typedef struct {
    const sbj *config;
    char line[2048];
    size_t used;
    size_t pending;
    int failure;
} probe_log;

static bool lookup_for(const char *text, const sbj *item) {
    const char *host = sbj_get_str(item, "server", "");
    size_t n = strlen(host);
    if (n && host[n - 1] == '.') --n;
    if (!n || strncasecmp(text, host, n)) return false;
    if (text[n] == '.') ++n;
    return !text[n] || text[n] == ':' || text[n] == ' ';
}

static void classify_line(probe_log *log) {
    log->line[log->used] = '\0';
    log->used = 0;
    const char *line = log->line;
    if (strcasestr(line, "domain resolver not found") || strcasestr(line, "missing domain resolver")) {
        log->failure = SB_PROBE_DNS_MISSING;
        return;
    }
    const char *host = strcasestr(line, "lookup ");
    if (!host) return;
    host += strlen("lookup ");
    bool started = !strncasecmp(host, "domain ", 7);
    bool success = !strncasecmp(host, "succeed for ", 12);
    bool failed = !strncasecmp(host, "failed for ", 11);
    if (started) host += 7;
    else if (success) host += 12;
    else if (failed) host += 11;
    bool relevant = lookup_for(host, sbj_arr_at(sbj_get(log->config, "outbounds"), 0));
    const sbj *servers = sbj_get(sbj_get(log->config, "dns"), "servers"), *server;
    SBJ_ARR_FOREACH(servers, i, server) {
        if (lookup_for(host, server)) relevant = true;
    }
    if (!relevant) return;
    /* The outer probe deadline may expire before the DNS library times out. */
    if (started) { ++log->pending; return; }
    if ((success || failed) && log->pending) --log->pending;
    if (success) return;
    const char *reason = strpbrk(host, ": ");
    if (!reason) return;
    if (strcasestr(reason, "empty result") || strcasestr(reason, "no such host") ||
        strcasestr(reason, "nxdomain") || strcasestr(reason, "no address"))
        log->failure = SB_PROBE_DNS_EMPTY;
    else if (strcasestr(reason, "refused") && !strcasestr(reason, "connection refused"))
        log->failure = SB_PROBE_DNS_REFUSED;
    else if (strcasestr(reason, "timeout") || strcasestr(reason, "deadline exceeded"))
        log->failure = SB_PROBE_DNS_TIMEOUT;
}

/* Drain even very verbose stderr without growing memory or starving the
 * deadline check. Preserve split lines and discard excessively long prefixes. */
static void read_probe_log(int fd, probe_log *log) {
    char bytes[4096];
    for (int reads = 0; reads < 16; ++reads) {
        ssize_t n = read(fd, bytes, sizeof bytes);
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; ++i) {
            if (bytes[i] == '\n') classify_line(log);
            else {
                if (log->used == sizeof log->line - 1) {
                    size_t drop = sizeof log->line / 2;
                    log->used -= drop;
                    memmove(log->line, log->line + drop, log->used);
                }
                log->line[log->used++] = bytes[i] ? bytes[i] : ' ';
            }
        }
    }
}

static int run_fetch(const char *binary, const char *config, const sbj *source) {
    /* Anonymous file: the child reads credentials on stdin. No shared path,
     * command-line credentials, API listener or change to a running core. */
    FILE *input = tmpfile();
    if (!input) return SB_PROBE_UNAVAILABLE;
    int result = SB_PROBE_UNAVAILABLE;
    int output[2] = {-1, -1};
    probe_log log = {.config = source, .failure = SB_PROBE_UNREACHABLE};
    if (fcntl(fileno(input), F_SETFD, FD_CLOEXEC) < 0 ||
        fputs(config, input) == EOF || fseek(input, 0, SEEK_SET) != 0) goto done;
    if (pipe2(output, O_CLOEXEC) != 0 || fcntl(output[0], F_SETFL, O_NONBLOCK) < 0) goto done;

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) goto done;
    pid_t child = -1;
    char *argv[] = {(char *)binary, "-c", "stdin", "tools", "--outbound", "probe",
                    "fetch", (char *)probe_url, NULL};
    int64_t start = sb_monotonic_ms();
    int spawned = -1;
    if (posix_spawn_file_actions_adddup2(&actions, fileno(input), STDIN_FILENO) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        posix_spawn_file_actions_adddup2(&actions, output[1], STDERR_FILENO) == 0)
        spawned = posix_spawnp(&child, binary, &actions, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(output[1]);
    output[1] = -1;
    if (spawned != 0) goto done;
    for (;;) {
        int status;
        pid_t waited = waitpid(child, &status, WNOHANG);
        if (waited < 0 && errno != EINTR) break;
        read_probe_log(output[0], &log);
        int64_t elapsed = sb_monotonic_ms() - start;
        if (waited == child) {
            if (WIFEXITED(status)) {
                int code = WEXITSTATUS(status);
                if (code == 0) result = (int)elapsed;
                else if (code != 126 && code != 127) {
                    if (log.used) classify_line(&log);
                    result = log.failure;
                }
            }
            break;
        }
        if (elapsed >= SB_PROBE_TIMEOUT_MS) {
            kill(child, SIGKILL);
            while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
            read_probe_log(output[0], &log);
            if (log.used) classify_line(&log);
            result = log.pending && log.failure == SB_PROBE_UNREACHABLE ? SB_PROBE_DNS_TIMEOUT : log.failure;
            break;
        }
        nanosleep(&(struct timespec){.tv_nsec = 5000000L}, NULL);
    }
done:
    if (output[0] >= 0) close(output[0]);
    if (output[1] >= 0) close(output[1]);
    fclose(input);
    return result;
}

int sb_probe_run(const sbj *value, const char *binary, uint32_t mark) {
    sb_proxy_node node;
    if (sb_proxy_node_from_json(value, &node, NULL) != 0) return SB_PROBE_UNAVAILABLE;
    sbj *outbound = sb_config_generate_outbound(&node, NULL);
    const sbj *metadata = sbj_get(node.protocol_config, "_sb_node_dns");
    if (outbound && metadata) sbj_set(outbound, "_sb_node_dns", sbj_clone(metadata));
    sb_proxy_node_free(&node);
    /* The config renderer falls back to direct for unknown types. A direct
     * connection would attribute the platform's own latency to the node. */
    if (!outbound || sbj_string_is(sbj_get(outbound, "type"), "direct")) {
        sbj_free(outbound);
        return SB_PROBE_UNAVAILABLE;
    }
    sbj_set_str(outbound, "tag", "probe");
    if (mark) sbj_set_int(outbound, "routing_mark", mark);
    sbj *config = sbj_object(), *outbounds = sbj_array();
    sbj_arr_push(outbounds, outbound);
    sbj_set(config, "outbounds", outbounds);
    sb_err err = {0};
    if (sb_node_dns_apply(config, &err) != 0) {
        sbj_free(config);
        return strstr(err.msg, "not found") || strstr(err.msg, "missing") ?
            SB_PROBE_DNS_MISSING : SB_PROBE_DNS_INVALID;
    }
    char *text = sbj_dump(config, -1);
    int result = text ? run_fetch(binary, text, config) : SB_PROBE_UNAVAILABLE;
    sbj_free(config);
    free(text);
    return result;
}

/* A length-prefixed JSON node and one signed 32-bit result, both lengths and
 * integers in network byte order. Only the platform owns the private socket. */
static bool transfer(int fd, void *data, size_t len, bool writing) {
    char *p = data;
    while (len) {
        ssize_t n = writing ? send(fd, p, len, MSG_NOSIGNAL) : recv(fd, p, len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return true;
}

static bool set_timeouts(int fd) {
    struct timeval tv = {.tv_sec = 10};
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv) == 0 &&
           setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv) == 0;
}

void sb_probe_serve_connection(int fd, const char *binary, uint32_t mark) {
    uint32_t wire;
    if (!set_timeouts(fd) || !transfer(fd, &wire, sizeof wire, false)) return;
    size_t n = ntohl(wire);
    if (!n || n > SB_PROBE_MAX_BYTES) return;
    char *data = sb_xmalloc(n);
    sbj *node = transfer(fd, data, n, false) ? sbj_parse_strict(data, n, NULL, 0) : NULL;
    free(data);
    int result = node ? sb_probe_run(node, binary, mark) : SB_PROBE_UNAVAILABLE;
    sbj_free(node);
    wire = htonl((uint32_t)result);
    transfer(fd, &wire, sizeof wire, true);
}

static int remote_probe(const char *path, const sbj *node) {
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof addr.sun_path) return SB_PROBE_UNAVAILABLE;
    strcpy(addr.sun_path, path);
    char *data = sbj_dump(node, -1);
    size_t n = data ? strlen(data) : 0;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int result = SB_PROBE_UNAVAILABLE;
    if (fd >= 0 && n && n <= SB_PROBE_MAX_BYTES && set_timeouts(fd) &&
        connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
        uint32_t wire = htonl((uint32_t)n);
        if (transfer(fd, &wire, sizeof wire, true) && transfer(fd, data, n, true) &&
            transfer(fd, &wire, sizeof wire, false)) {
            int32_t value = (int32_t)ntohl(wire);
            if (value >= SB_PROBE_DNS_INVALID && value <= SB_PROBE_TIMEOUT_MS + 1000) result = value;
        }
    }
    if (fd >= 0) close(fd);
    free(data);
    return result;
}

int sb_node_probe(const sb_proxy_record *node, const char *binary, sb_err *err,
                  double *latency, bool *measured) {
    return sb_node_probe_diagnostic(node, binary, latency, measured, NULL, err);
}

int sb_node_probe_diagnostic(const sb_proxy_record *node, const char *binary,
                             double *latency, bool *measured, const char **dns_error, sb_err *err) {
    sb_proxy_node render = {.id = node->id, .id_len = strlen(node->id),
        .tag = "probe", .tag_len = 5, .enabled = true,
        .type = node->node_type, .type_len = node->node_type_len,
        .server = node->server, .server_len = node->server_len, .server_port = node->server_port,
        .protocol_config = node->protocol_config};
    sbj *value = sb_proxy_node_to_json(&render);
    const char *socket_path = getenv("SB_EASY_PROBE_SOCKET");
    int result = socket_path && *socket_path ? remote_probe(socket_path, value)
                                            : sb_probe_run(value, binary, 0);
    sbj_free(value);
    if (dns_error) {
        switch (result) {
        case SB_PROBE_DNS_EMPTY: *dns_error = "empty_result"; break;
        case SB_PROBE_DNS_REFUSED: *dns_error = "refused"; break;
        case SB_PROBE_DNS_TIMEOUT: *dns_error = "timeout"; break;
        case SB_PROBE_DNS_MISSING: *dns_error = "missing_resolver"; break;
        case SB_PROBE_DNS_INVALID: *dns_error = "invalid_resolver"; break;
        default: *dns_error = NULL; break;
        }
    }
    if (result == SB_PROBE_UNAVAILABLE)
        return sb_fail(err, SB_ERR_UNAVAILABLE, "Platform latency checker unavailable");
    *measured = result >= 0;
    *latency = *measured ? result : 0;
    return 0;
}
