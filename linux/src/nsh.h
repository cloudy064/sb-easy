#ifndef SB_LINUX_NSH_H
#define SB_LINUX_NSH_H
#include <gtk/gtk.h>
#include <stdbool.h>

/* The view owns its private WebKit context and the latest pending document.
 * A null choice reports a failed player. The host can keep using GTK. */
typedef void (*sbl_choice_fn)(const char* id, void* user);
GtkWidget* sbl_nsh_new(sbl_choice_fn select, void* user);
void sbl_nsh_update(GtkWidget* view, const char* json);
#ifdef SBL_UI_TEST
bool sbl_nsh_ready(GtkWidget* view);
void sbl_nsh_press_connection(GtkWidget* view);
#endif
#endif
