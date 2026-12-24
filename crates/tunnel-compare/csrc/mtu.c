/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * openconnect's MTU calculations, reached as its tests/gp-esp-mtu.c reaches
 * them: a zeroed openconnect_info without a socket (ssl_fd -1), so that the
 * path MTU in basemtu, or the user's MTU in reqmtu, alone decides.
 */
#include <config.h>

#include "openconnect-internal.h"

#include <stdlib.h>
#include <string.h>

/* An ESP suite as gpst.c sets it up from the getconfig. */
struct tc_suite {
	int enc;
	int hmac;
	int enc_key_len;
	int hmac_key_len;
	int gcm_icv;
};

struct tc_tunnel {
	struct vpn_proto proto;
	struct sockaddr_storage peer;
	struct openconnect_info vpninfo;
};

/* family: 4 or 6. With a suite, the ESP keys are set up, all zeros. */
static struct tc_tunnel *tc_open(const struct tc_suite *suite, int family,
				 int path_mtu, int user_mtu)
{
	struct tc_tunnel *tunnel = calloc(1, sizeof(*tunnel));
	struct openconnect_info *vpninfo;

	if (!tunnel)
		return NULL;
	vpninfo = &tunnel->vpninfo;
	tunnel->proto.proto = PROTO_GPST;
	tunnel->peer.ss_family = family == 6 ? AF_INET6 : AF_INET;
	vpninfo->proto = &tunnel->proto;
	vpninfo->peer_addr = (struct sockaddr *)&tunnel->peer;
	vpninfo->dtls_addr = (struct sockaddr *)&tunnel->peer;
	vpninfo->basemtu = path_mtu;
	vpninfo->reqmtu = user_mtu;
	vpninfo->ssl_fd = -1;
	vpninfo->verbose = -1;
	if (suite) {
		vpninfo->esp_enc = suite->enc;
		vpninfo->esp_hmac = suite->hmac;
		vpninfo->enc_key_len = suite->enc_key_len;
		vpninfo->hmac_key_len = suite->hmac_key_len;
		vpninfo->esp_gcm_icv = suite->gcm_icv;
		if (openconnect_init_ssl() ||
		    openconnect_setup_esp_keys(vpninfo, 0)) {
			free(tunnel);
			return NULL;
		}
	}
	return tunnel;
}

static void tc_close(struct tc_tunnel *tunnel, int esp)
{
	if (esp)
		esp_shutdown(&tunnel->vpninfo);
	free(tunnel);
}

/* esp_calculate_mtu(), or a negative errno. */
int tc_esp_mtu(const struct tc_suite *suite, int family, int path_mtu,
	       int user_mtu)
{
	struct tc_tunnel *tunnel = tc_open(suite, family, path_mtu, user_mtu);
	int mtu;

	if (!tunnel)
		return -EIO;
	mtu = esp_calculate_mtu(&tunnel->vpninfo);
	tc_close(tunnel, 1);
	return mtu;
}

/* The MTU of the TLS tunnel, as gpst.c computes it without ESP. */
int tc_tls_mtu(int family, int path_mtu, int user_mtu)
{
	struct tc_tunnel *tunnel = tc_open(NULL, family, path_mtu, user_mtu);
	int mtu;

	if (!tunnel)
		return -ENOMEM;
	mtu = calculate_mtu(&tunnel->vpninfo, 0, TLS_OVERHEAD, 0, 1);
	tc_close(tunnel, 0);
	return mtu;
}

/* What a packet of inner_len bytes takes on the path once
 * construct_esp_packet() sealed it: the IP and UDP headers and the ESP
 * packet, as tests/gp-esp-mtu.c counts it. A negative errno on failure. */
int tc_esp_wire_size(const struct tc_suite *suite, int family, int inner_len)
{
	struct tc_tunnel *tunnel = tc_open(suite, family, 0, 0);
	struct pkt *pkt;
	int len;

	if (!tunnel)
		return -EIO;
	pkt = calloc(1, sizeof(*pkt) + inner_len + tunnel->vpninfo.pkt_trailer);
	if (!pkt) {
		tc_close(tunnel, 1);
		return -ENOMEM;
	}
	pkt->len = inner_len;
	len = construct_esp_packet(&tunnel->vpninfo, pkt, IPPROTO_IPIP);
	free(pkt);
	tc_close(tunnel, 1);
	if (len < 0)
		return len;
	return (family == 6 ? 40 : 20) + 8 + len;
}
