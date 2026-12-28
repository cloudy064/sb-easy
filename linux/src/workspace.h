#ifndef SB_LINUX_WORKSPACE_H
#define SB_LINUX_WORKSPACE_H
#include "controller.h"

typedef enum {
    HOME,
    PROXIES,
    SUBSCRIPTIONS,
    ROUTING,
    TRAFFIC,
    TOOLS,
    SETTINGS
} sbl_page;
typedef enum {
    COMMAND,
    PAGE,
    GROUP,
    FILE_PICKER,
    ADD_RULE,
    REMOVE_RULE,
    MODE,
    SOFTWARE,
    DETAILS
} sbl_op;
typedef struct {
    sbl_op op;
    sbl_action action;
    const char *x, *y;
    int number;
} sbl_choice;

typedef struct {
    sbl_page page;
    char *group, *profile;
    GHashTable* choices;
    sbj* delays;
    char* probe;
} sbl_workspace;

typedef struct {
    sbj* view;
    GHashTable* names;
    bool tun, connecting, busy;
    const char *up, *down, *total;
} sbl_presentation;

char* sbl_document(sbl_workspace* ui, const sbl_presentation* state);
void sbl_workspace_free(sbl_workspace* ui);
#endif
