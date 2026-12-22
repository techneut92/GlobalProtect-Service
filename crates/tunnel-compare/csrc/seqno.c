/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * openconnect's replay window, esp-seqno.c, compiled as its tests/seqtest.c
 * compiles it: with a stub openconnect_info and vpn_progress instead of
 * openconnect-internal.h. Its function is renamed, so that it cannot stand
 * in for the one of libopenconnect, which the same test binaries link.
 */
#include <config.h>

#include <stdint.h>

#define __OPENCONNECT_INTERNAL_H__

#define vpn_progress(v, d, ...) do { } while (0)
#define _(x) x
#define verify_packet_seqno tc_esp_seqno_verify

struct openconnect_info {
	int esp_replay_protect;
};

struct esp {
	uint64_t seq_backlog;
	uint64_t seq;
};

#include "esp-seqno.c"

/* Checks seq against the window, with replay protection on as for
 * GlobalProtect, and moves the window. 0 accepts the packet. */
int tc_verify_seqno(uint64_t *next, uint64_t *backlog, uint32_t seq)
{
	struct openconnect_info vpninfo = { 1 };
	struct esp esp = { *backlog, *next };
	int ret = tc_esp_seqno_verify(&vpninfo, &esp, seq);

	*next = esp.seq;
	*backlog = esp.seq_backlog;
	return ret;
}
