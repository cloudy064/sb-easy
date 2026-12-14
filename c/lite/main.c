#include "lite.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

volatile sig_atomic_t lite_stop, lite_refresh;

static void handle_signal(int sig) {
    if (sig == SIGUSR1)
        lite_refresh = 1;
    else
        lite_stop = 1;
}

/* The launcher holds lite.lock across worker swaps. Check both its file and
 * working directory before signalling, even if the kernel has reused a PID. */
static int signal_launcher(int lock, int sig) {
    char pid_text[24] = {0}, path[80];
    ssize_t n = pread(lock, pid_text, sizeof pid_text - 1, 0);
    if (n <= 0 || strspn(pid_text, "0123456789") != (size_t)n)
        return 1;
    long pid = strtol(pid_text, NULL, 10);
    if (pid <= 1 || pid > INT_MAX)
        return 1;
    struct stat self, other;
    const char* names[] = {"exe", "cwd"};
    for (size_t i = 0; i < 2; i++) {
        snprintf(path, sizeof path, "/proc/self/%s", names[i]);
        if (stat(path, &self))
            return 1;
        snprintf(path, sizeof path, "/proc/%ld/%s", pid, names[i]);
        if (stat(path, &other) || self.st_dev != other.st_dev ||
            self.st_ino != other.st_ino)
            return 1;
    }
    if (kill((pid_t)pid, sig))
        return 1;
    if (sig == SIGTERM) {
        for (int i = 0; i < 350; i++) {
            if (!flock(lock, LOCK_EX | LOCK_NB))
                return 0;
            lite_pause(100);
        }
        return 1;
    }
    return 0;
}

static int worker(bool trial) {
    lite_options opt = {0};
    int result = LITE_INVALID;
    if (lite_load_options(&opt))
        lite_log("Invalid options.json");
    else
        result = lite_worker(&opt, trial);
    sbj_free(opt.document);
    return result;
}

static int run(const char* verb, const char* bundle) {
    if (!strcmp(verb, "run"))
        return lite_supervise(bundle);
    if (!strcmp(verb, "rollback"))
        return lite_rollback();
    if (!strcmp(verb, "cleanup")) {
        lite_options fallback = {.bundle = bundle, .ingress = "mixed"};
        return lite_net(&fallback, "down");
    }
    if (!strcmp(verb, "check")) {
        lite_options opt = {0};
        int rc = lite_load_options(&opt);
        if (!rc) {
            sbj* state = lite_json("confirmed.json", LITE_MAX_STATE + 4096);
            sbj* cfg = lite_compile(&opt, state);
            if (cfg) {
                rc = lite_save("check.json", cfg) || lite_check(&opt, "check.json");
                unlink("check.json");
            } else if (!access("confirmed.json", F_OK))
                rc = 1;
            if (!rc)
                puts(cfg ? "options and cached runtime valid"
                         : "options valid; no cache");
            sbj_free(cfg);
            sbj_free(state);
        }
        sbj_free(opt.document);
        return rc ? LITE_INVALID : 0;
    }
    return LITE_INVALID;
}

int main(int argc, char** argv) {
    umask(0077);
    if (argc == 2 && (!strcmp(argv[1], "--version") || !strcmp(argv[1], "version"))) {
        printf("sb-easy-lite %s %s (sing-box %s)\n", SB_EASY_VERSION, LITE_TARGET,
               LITE_CORE);
        return 0;
    }
    struct sigaction action = {.sa_handler = handle_signal};
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGUSR1, &action, NULL);
    signal(SIGPIPE, SIG_IGN);
    if (argc == 2 && (!strcmp(argv[1], "worker") || !strcmp(argv[1], "trial")) &&
        getenv("SB_LITE_BUNDLE") && getenv("SB_LITE_ENGINE"))
        return worker(!strcmp(argv[1], "trial"));
    if (argc != 4 || strcmp(argv[2], "--state") || !*argv[3]) {
        fprintf(stderr,
                "usage: sb-easy-lite run|status|refresh|stop|check|cleanup|rollback "
                "--state DIRECTORY\n");
        return LITE_INVALID;
    }
    char self[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", self, sizeof self - 1);
    if (len <= 0 || len >= (ssize_t)sizeof self - 1)
        return 1;
    self[len] = 0;
    char* slash = strrchr(self, '/');
    if (!slash)
        return 1;
    *slash = 0;
    if (!strcmp(argv[1], "run") && mkdir(argv[3], 0700) && errno != EEXIST)
        return 1;
    int dir = open(argv[3], O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_RDONLY);
    struct stat st;
    if (dir < 0 || fstat(dir, &st) || st.st_uid != geteuid() || (st.st_mode & 0077) ||
        fchdir(dir)) {
        fputs("State must be a private directory (0700) owned by the current user.\n",
              stderr);
        return LITE_INVALID;
    }
    close(dir);
    int lock = open("lite.lock", O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_CREAT, 0600);
    if (lock < 0)
        return 1;
    bool busy = flock(lock, LOCK_EX | LOCK_NB) != 0;
    if (busy && errno != EWOULDBLOCK)
        return 1;
    if (!strcmp(argv[1], "stop"))
        return busy ? signal_launcher(lock, SIGTERM) : 0;
    if (!strcmp(argv[1], "refresh"))
        return busy ? signal_launcher(lock, SIGUSR1) : 3;
    if (!strcmp(argv[1], "status")) {
        sbj* state = lite_json("status.json", 16384);
        if (!state)
            state = sbj_object();
        sbj_set_bool(state, "daemon", busy);
        if (!busy)
            sbj_set_bool(state, "running", false);
        char* text = sbj_dump(state, 2);
        puts(text);
        free(text);
        sbj_free(state);
        return busy ? 0 : 3;
    }
    if (busy) {
        fputs("Lite is already running.\n", stderr);
        return 1;
    }
    if (!strcmp(argv[1], "run")) {
        if (ftruncate(lock, 0) || dprintf(lock, "%ld", (long)getpid()) <= 0)
            return 1;
        unlink("status.json");
    }
    char* engine = sb_asprintf("%s/sing-box", self);
    char* ca = !access("ca.pem", R_OK) ? sb_strdup("ca.pem")
                                       : sb_asprintf("%s/cacert.pem", self);
    setenv("SB_LITE_CA", ca, 1);
    setenv("SB_LITE_BUNDLE", self, 1);
    setenv("SB_LITE_ENGINE", engine, 1);
    free(engine);
    free(ca);
    int rc = run(argv[1], self);
    close(lock);
    return rc;
}
