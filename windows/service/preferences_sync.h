#ifndef SBW_PREFERENCES_SYNC_H
#define SBW_PREFERENCES_SYNC_H
#include "preferences_cloud.h"

/* A foreground page owns this state through its cloud session. The service
 * only expires idle sessions on its own. No timer here initiates network I/O. */
typedef struct sbw_preferences_sync {
    char *password, *digest, *envelope_digest;
    int64_t revision;
    uint64_t expires;
    bool sending, groups, auto_add, reviewed, pending;
} sbw_preferences_sync;

void sbw_preferences_sync_stop(sbw_preferences_sync *sync);
void sbw_preferences_sync_expire(sbw_preferences_sync *sync, uint64_t now);
/* Only a non-NULL *apply may be committed through apply_local_identity. Stop
 * the session if native config validation or committing that change fails. */
sbj *sbw_preferences_sync_call(sbw_preferences_sync *sync, sbw_preferences_cloud *cloud,
    const sbj *identity, const sbj *params, HANDLE cancel, sbj **apply, sbw_error *error);
#endif
