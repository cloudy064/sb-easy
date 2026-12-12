#ifndef SB_QR_H
#define SB_QR_H

#include "sb/util.h"

/* Returns an owned QR SVG for enrollment, or NULL with err set if too long. */
char *sb_qr_svg_for_text(const char *text, sb_err *err);

#endif
