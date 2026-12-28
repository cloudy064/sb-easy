#ifndef SB_NODE_DNS_H
#define SB_NODE_DNS_H

#include "sb/json.h"

/* Compile node-scoped resolver metadata into a runtime copy and check references.
 * On error discard the partially assembled copy. Never mutates persisted sources. */
int sb_node_dns_apply(sbj *config, sb_err *err);
/* As above, incrementing *changes for transforms that preserve unchanged bytes. */
int sb_node_dns_apply_tracked(sbj *config, size_t *changes, sb_err *err);
/* Read-only check for missing node resolvers and DNS/detour dependency cycles. */
int sb_node_dns_validate_config(const sbj *config, sb_err *err);

#endif
