#ifndef SBW_TRAY_BRIDGE_H
#define SBW_TRAY_BRIDGE_H
#include "../common.h"

typedef struct sbw_tray_input {
    bool version4, has_click;
    DWORD last_click;
} sbw_tray_input;

typedef enum sbw_tray_action {
    SBW_TRAY_IGNORE, SBW_TRAY_OPEN, SBW_TRAY_MENU
} sbw_tray_action;

sbw_tray_action sbw_tray_notification(sbw_tray_input *input, LPARAM notification,
                                      DWORD message_time, UINT double_click_time);

/* Parse only the versioned browser RPC contract and explicit operation list.
 * Returned JSON and URL are owned by the caller. No service calls occur here. */
sbj *sbw_tray_request(const char *body, size_t length, sbw_error *error);
wchar_t *sbw_tray_browser_url(unsigned short port, const char *token, sbw_error *error);
bool sbw_tray_arguments(int count, const wchar_t *const *arguments, bool *background);
#endif
