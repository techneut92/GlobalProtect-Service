/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * openconnect's LZO decoder, lzo.c. Its function is renamed, so that it
 * cannot stand in for the one of libopenconnect, which the same test
 * binaries link.
 */
#define av_lzo1x_decode tc_lzo1x_decode

#include "lzo.c"
