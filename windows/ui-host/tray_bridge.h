#ifndef SBW_TRAY_BRIDGE_H
#define SBW_TRAY_BRIDGE_H
#include "../common.h"
#include "local_web.h"

typedef struct sbw_tray_input {
    bool version4, has_click;
    DWORD last_click;
} sbw_tray_input;

typedef enum sbw_tray_action {
    SBW_TRAY_IGNORE, SBW_TRAY_OPEN, SBW_TRAY_MENU
} sbw_tray_action;

sbw_tray_action sbw_tray_notification(sbw_tray_input *input, LPARAM notification,
                                      DWORD message_time, UINT double_click_time);

/* Only copy the display state and bounded list of default exits across threads.
 * Keep the original UTF-8 tag separate from the escaped Windows menu text. */
enum { SBW_TRAY_NODES = 24, SBW_TRAY_TAG = 513 };
typedef struct sbw_tray_view {
    const wchar_t *phase;
    bool running, stopped, can_start, can_stop, automatic, inherited, editable, more;
    bool subscription_warning, degraded;
    char outbound[SBW_TRAY_TAG], etag[SBW_TRAY_TAG];
    size_t count;
    char nodes[SBW_TRAY_NODES][SBW_TRAY_TAG];
} sbw_tray_view;

typedef enum sbw_tray_command {
    SBW_TRAY_POLL, SBW_TRAY_CONNECT, SBW_TRAY_DISCONNECT, SBW_TRAY_SELECT, SBW_TRAY_INHERIT
} sbw_tray_command;
typedef struct sbw_tray_job {
    sbw_tray_command command;
    bool automatic;
    char node[SBW_TRAY_TAG], etag[SBW_TRAY_TAG];
} sbw_tray_job;

/* Called on the worker only. A non-NULL return is a fixed, user-safe failure. */
const wchar_t *sbw_tray_run(sbw_tray_view *view, const sbw_tray_job *job, sbw_local_web_rpc rpc, void *user);
bool sbw_tray_subscription_warning(const sbj *sources, int64_t now);
bool sbw_tray_reminder_due(int64_t last, int64_t now);
void sbw_tray_label(wchar_t *text, size_t capacity, const char *tag, bool menu);

/* Parse only the versioned browser RPC contract and explicit operation list.
 * Returned JSON and URL are owned by the caller. No service calls occur here. */
sbj *sbw_tray_request(const char *body, size_t length, sbw_error *error);
wchar_t *sbw_tray_browser_url(unsigned short port, const char *token, sbw_error *error);
bool sbw_tray_arguments(int count, const wchar_t *const *arguments, bool *background);
#endif
