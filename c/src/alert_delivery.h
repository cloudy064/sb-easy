#ifndef SB_ALERT_DELIVERY_H
#define SB_ALERT_DELIVERY_H

#include "sb/database.h"
#include "sb/json.h"
#include "sb/http_client.h"

/* One monitor owns dispatch. Senders never run under the database mutex. */
typedef int (*sb_alert_send)(const sb_http_request *, sb_http_response *, sb_err *);
typedef struct {
    const char *url;
    const char *secret;
    sb_alert_send send;
} sb_alert_sink;

int sb_alert_configure(sb_database *database, const sb_alert_sink *sink, sb_err *err);
int sb_alert_dispatch(sb_database *database, const sb_alert_sink *sink, int64_t now, sb_err *err);
sbj *sb_alert_status(sb_database *database, sb_err *err);
#endif
