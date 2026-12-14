#ifndef SB_EASY_LITE_H
#define SB_EASY_LITE_H

#include "sb/agent_client.h"
#include "sb/http_client.h"
#include <signal.h>
#include <sys/types.h>

#define LITE_MAX_STATE (2 * 1024 * 1024)
#define LITE_STAGED 42
#define LITE_INVALID 64
#define LITE_MAX_INTERFACES 8
/* Allow a brief scheduler or flash stall without dropping all client flows.
 * Three seconds between checks + this timeout + a 3.5 s forced shutdown. */
#define LITE_HEALTH_MS 6000

typedef struct {
    /* All strings point into the owned document or process environment. */
    sbj* document;
    const char *bundle, *engine, *ingress, *listen, *model, *probe, *updates;
    const char* interfaces[LITE_MAX_INTERFACES + 1];
    int port, interval;
    bool fail_open;
} lite_options;

typedef struct {
    pid_t pid;
    int control;
    sbj* stats;
} lite_core;

extern volatile sig_atomic_t lite_stop, lite_refresh;
int64_t lite_now_ms(void);
void lite_pause(int ms);
void lite_log(const char* message);
char* lite_read(const char* path, size_t limit, size_t* length);
sbj* lite_json(const char* path, size_t limit);
int lite_write(const char* path, const void* data, size_t length, mode_t mode);
int lite_save(const char* path, const sbj* value);
bool lite_clean(const char* text);
bool lite_url(const char* url);
int lite_load_options(lite_options* opt);
int lite_wait(pid_t pid, int timeout_ms);
void lite_terminate(pid_t pid);
void lite_child(pid_t parent);
int lite_net(const lite_options* opt, const char* action);
int lite_check(const lite_options* opt, const char* file);
int lite_start(const lite_options* opt, lite_core* core, const char* file);
int lite_sample(lite_core* core, int timeout_ms);
void lite_halt(lite_core* core);
bool lite_probe(const lite_options* opt, const char* url);
sbj* lite_compile(const lite_options* opt, const sbj* state);
const char* lite_mode(const sbj* state);
int lite_worker(const lite_options* opt, bool trial);
int lite_supervise(const char* bundle);
int lite_rollback(void);
sbj* lite_slots(void);
int lite_stage(const lite_options* opt, int64_t sequence);
#endif
