#include "lite.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifdef __ANDROID__
#define LITE_SHELL "/system/bin/sh"
#else
#define LITE_SHELL "/bin/sh"
#endif

void lite_child(pid_t parent) {
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
        _exit(127);
    signal(SIGTERM, SIG_DFL);
    signal(SIGINT, SIG_DFL);
    signal(SIGUSR1, SIG_DFL);
}

static int wait_for(pid_t pid, int timeout_ms, bool interruptible) {
    int64_t limit = lite_now_ms() + timeout_ms;
    do {
        int status;
        pid_t got = waitpid(pid, &status, WNOHANG);
        if (got == pid)
            return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        if (got < 0 && errno != EINTR)
            return -1;
        if (interruptible && lite_stop)
            break;
        lite_pause(25);
    } while (lite_now_ms() < limit);
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) == -1 && errno == EINTR) {
    }
    return -1;
}

int lite_wait(pid_t pid, int timeout_ms) {
    return pid > 0 ? wait_for(pid, timeout_ms, true) : -1;
}

void lite_terminate(pid_t pid) {
    if (pid <= 0)
        return;
    kill(pid, SIGTERM);
    wait_for(pid, 3500, false);
}

int lite_net(const lite_options* opt, const char* action) {
    if (!strcmp(opt->ingress, "mixed") && access("network.active", F_OK) &&
        access("network.tun", F_OK))
        return 0;
    char* script = sb_asprintf("%s/network.sh", opt->bundle);
    pid_t parent = getpid(), child = fork();
    if (!child) {
        lite_child(parent);
        const char* args[7 + LITE_MAX_INTERFACES] = {LITE_SHELL,
                                                     script,
                                                     action,
                                                     opt->ingress,
                                                     opt->fail_open ? "open" : "closed",
                                                     NULL};
        for (int i = 0; opt->interfaces[i]; ++i)
            args[i + 5] = opt->interfaces[i];
        execv(LITE_SHELL, (char* const*)args);
        _exit(127);
    }
    free(script);
    return child < 0 ? -1 : wait_for(child, 15000, false);
}

static void quiet(void) {
    int fd = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (fd < 0 || dup2(fd, STDIN_FILENO) < 0 || dup2(fd, STDOUT_FILENO) < 0 ||
        dup2(fd, STDERR_FILENO) < 0)
        _exit(127);
    if (fd > 2)
        close(fd);
}

int lite_check(const lite_options* opt, const char* file) {
    pid_t parent = getpid(), child = fork();
    if (!child) {
        lite_child(parent);
        quiet();
        execl(opt->engine, "sing-box", "check", "-c", file, (char*)NULL);
        _exit(127);
    }
    return lite_wait(child, 12000);
}

/* Unlike polling schedules, an in-flight heartbeat must not charge time the
 * device spent asleep. A report already queued when we wake is still valid. */
static int64_t awake_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int lite_sample(lite_core* core, int timeout_ms) {
    if (core->pid <= 0)
        return -1;
    if (core->stats && send(core->control, "S", 1, MSG_NOSIGNAL) != 1)
        return -1;
    int64_t deadline = awake_ms() + timeout_ms;
    struct pollfd p = {.fd = core->control, .events = POLLIN};
    while (!lite_stop) {
        int64_t left = deadline - awake_ms();
        int rc = poll(&p, 1, left > 200 ? 200 : left > 0 ? (int)left : 0);
        if (rc < 0 && errno == EINTR)
            continue;
        if (rc < 0)
            return -1;
        if (!rc && left <= 0)
            return -1;
        if (!rc)
            continue;
        char buf[4096];
        ssize_t n = recv(core->control, buf, sizeof buf, MSG_DONTWAIT);
        if (n <= 0 || n >= (ssize_t)sizeof buf)
            return -1;
        sbj* stats = sbj_parse_strict(buf, (size_t)n, NULL, 0);
        if (!sbj_is_string(sbj_get(stats, "version")) ||
            !sbj_is_integer(sbj_get(stats, "up_total")) ||
            !sbj_is_integer(sbj_get(stats, "down_total")) ||
            !sbj_is_integer(sbj_get(stats, "conn_count"))) {
            sbj_free(stats);
            return -1;
        }
        sbj_free(core->stats);
        core->stats = stats;
        return 0;
    }
    return -1;
}

void lite_halt(lite_core* core) {
    if (core->control >= 0)
        close(core->control);
    core->control = -1;
    lite_terminate(core->pid);
    core->pid = 0;
    sbj_free(core->stats);
    core->stats = NULL;
}

int lite_start(const lite_options* opt, lite_core* core, const char* file) {
    if (!strcmp(opt->ingress, "tun") && lite_net(opt, "prepare"))
        return -1;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair))
        return -1;
    pid_t parent = getpid(), child = fork();
    if (!child) {
        lite_child(parent);
        close(pair[0]);
        quiet();
        if (dup2(pair[1], 3) < 0 || fcntl(3, F_SETFD, 0) < 0)
            _exit(127);
        if (pair[1] != 3)
            close(pair[1]);
        setenv("SB_LITE_CONTROL", "3", 1);
        setenv("GOMEMLIMIT", "32MiB", 1);
        setenv("GOMAXPROCS", "2", 1);
        execl(opt->engine, "sing-box", "run", "-c", file, (char*)NULL);
        _exit(127);
    }
    close(pair[1]);
    if (child < 0) {
        close(pair[0]);
        return -1;
    }
    core->pid = child;
    core->control = pair[0];
    /* The first message is emitted after Start and selector reconciliation.
     * An exec, successful syntax check or delivered signal is insufficient. */
    if (lite_sample(core, 30000) || lite_net(opt, "up") ||
        lite_sample(core, LITE_HEALTH_MS)) {
        lite_halt(core);
        return -1;
    }
    return 0;
}

bool lite_probe(const lite_options* opt, const char* url) {
    if (!url)
        return true;
    char proxy[64];
    snprintf(proxy, sizeof proxy, "http://127.0.0.1:%d", opt->port);
    sb_http_request req = {.method = "GET",
                           .url = url,
                           .proxy = proxy,
                           .max_body_bytes = 32768,
                           .timeout_ms = 6000,
                           .user_agent = "sb-easy-lite/" SB_EASY_VERSION};
    sb_http_response response = {0};
    int rc = sb_http_perform(&req, &response, NULL);
    bool ok = !rc && response.status >= 200 && response.status < 300;
    sb_http_response_free(&response);
    return ok;
}
