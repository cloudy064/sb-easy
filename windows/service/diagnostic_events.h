#ifndef SBW_DIAGNOSTIC_EVENTS_H
#define SBW_DIAGNOSTIC_EVENTS_H
#include "sb/json.h"
#include <stdint.h>

/* Serialised by the owning logger. No raw log text is retained. */
typedef struct sbw_events sbw_events;
sbw_events *sbw_events_new(void);
void sbw_events_clear(sbw_events *events);
void sbw_events_record(sbw_events *events, const char *utc, uint64_t ms, bool service, const char *line);
sbj *sbw_events_snapshot(const sbw_events *events, uint64_t ms);
#endif
