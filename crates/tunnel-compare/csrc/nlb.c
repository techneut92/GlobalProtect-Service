/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * openconnect's NLB code, gpst_nlb.c, over a zeroed openconnect_info with one
 * end of a socketpair as its ESP socket. Its functions are renamed, so that
 * they cannot stand in for those of libopenconnect, which the same test
 * binaries link; the clock and the random bytes come from the caller.
 */
#define gpst_nlb_prepare tc_gpst_nlb_prepare
#define gpst_nlb_probe_payload tc_gpst_nlb_probe_payload
#define gpst_nlb_control_ready tc_gpst_nlb_control_ready
#define gpst_nlb_send_tunnel_request tc_gpst_nlb_send_tunnel_request
#define gpst_nlb_handle_tunnel_response tc_gpst_nlb_handle_tunnel_response
#define gpst_nlb_restore tc_gpst_nlb_restore
#define gpst_nlb_udp_closed tc_gpst_nlb_udp_closed
#define gpst_nlb_restore_complete tc_gpst_nlb_restore_complete
#define gpst_nlb_report_timeout tc_gpst_nlb_report_timeout
#define gpst_nlb_parse_ssl_response tc_gpst_nlb_parse_ssl_response
#define gpst_nlb_apply_routes tc_gpst_nlb_apply_routes
#define gpst_nlb_apply_tunnel_config tc_gpst_nlb_apply_tunnel_config
#define gpst_nlb_handle_ssl_connect_response tc_gpst_nlb_handle_ssl_connect_response

#include <config.h>

#include "openconnect-internal.h"

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* The tests of one binary run on several threads. */
static __thread time_t tc_now;
static __thread const unsigned char *tc_random;

static time_t tc_time(time_t *t)
{
	if (t)
		*t = tc_now;
	return tc_now;
}

static int tc_openconnect_random(void *bytes, int len)
{
	if (!tc_random || len != 32)
		return -EIO;
	memcpy(bytes, tc_random, len);
	return 0;
}

#define time(t) tc_time(t)
#define openconnect_random tc_openconnect_random

#include "gpst_nlb.c"

struct tc_nlb {
	struct vpn_proto proto;
	struct openconnect_info vpninfo;
	int peer;
	char *log;
	size_t log_len;
};

/* Each line as its level, a tab, its text without the last line feed, and a
 * record separator, as a text can hold line feeds of its own. */
static void tc_progress(void *data, int level, const char *fmt, ...)
{
	struct tc_nlb *nlb = data;
	char *line = NULL, *log;
	va_list args;
	int len;

	va_start(args, fmt);
	len = vasprintf(&line, fmt, args);
	va_end(args);
	if (len < 0)
		return;
	log = realloc(nlb->log, nlb->log_len + len + 8);
	if (log) {
		nlb->log = log;
		nlb->log_len += sprintf(log + nlb->log_len, "%d\t", level);
		if (len && line[len - 1] == '\n')
			len--;
		memcpy(log + nlb->log_len, line, len);
		nlb->log_len += len;
		memcpy(log + nlb->log_len, "\x1e", 2);
		nlb->log_len++;
	}
	free(line);
}

void tc_nlb_free(struct tc_nlb *nlb)
{
	struct gp_nlb_config *config = &nlb->vpninfo.gp_nlb;

	free_split_routes(&nlb->vpninfo.ip_info);
	free_optlist(nlb->vpninfo.cstp_options);
	free(config->enc_hs_key);
	free(config->tunnel_opaque);
	free(config->inner_gw_ip);
	free(config->inner_gw_ip6);
	free(config->tunnel_vip);
	free(config->tunnel_vip6);
	close(nlb->vpninfo.dtls_fd);
	close(nlb->peer);
	free(nlb->log);
	free(nlb);
}

/* A client after a getconfig that gave it these addresses and elements;
 * without an hs_key none is NLB's. */
struct tc_nlb *tc_nlb_new(const unsigned char *hs_key, int hs_key_len,
			  const char *enc_hs_key, const char *tunnel_opaque,
			  const char *vip, const char *ip, const char *ipv6,
			  const char *dns)
{
	struct tc_nlb *nlb = calloc(1, sizeof(*nlb));
	struct openconnect_info *vpninfo;
	int sockets[2];

	if (!nlb)
		return NULL;
	if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK, 0, sockets)) {
		free(nlb);
		return NULL;
	}
	vpninfo = &nlb->vpninfo;
	nlb->proto.proto = PROTO_GPST;
	nlb->peer = sockets[1];
	vpninfo->proto = &nlb->proto;
	vpninfo->dtls_fd = sockets[0];
	vpninfo->ssl_fd = -1;
	vpninfo->verbose = PRG_TRACE;
	vpninfo->progress = tc_progress;
	vpninfo->cbdata = nlb;
	if (hs_key) {
		vpninfo->gp_nlb.enabled = 1;
		vpninfo->gp_nlb.hs_key_len = hs_key_len;
		memcpy(vpninfo->gp_nlb.hs_key, hs_key,
		       hs_key_len < 32 ? hs_key_len : 32);
		vpninfo->gp_nlb.enc_hs_key = strdup(enc_hs_key);
		vpninfo->gp_nlb.tunnel_opaque = strdup(tunnel_opaque);
	}
	if (vip)
		vpninfo->gp_nlb.tunnel_vip = strdup(vip);
	if (ip)
		vpninfo->ip_info.addr =
			add_option_dup(&vpninfo->cstp_options, "ipaddr", ip, -1);
	if (ipv6)
		vpninfo->ip_info.addr6 =
			add_option_dup(&vpninfo->cstp_options, "ipaddr6", ipv6, -1);
	if (dns)
		vpninfo->ip_info.dns[0] =
			add_option_dup(&vpninfo->cstp_options, "DNS", dns, -1);
	return nlb;
}

/* An access route of the getconfig; as in gpst.c, the latest one leads. */
void tc_nlb_add_route(struct tc_nlb *nlb, const char *route)
{
	struct openconnect_info *vpninfo = &nlb->vpninfo;
	struct oc_split_include *include = calloc(1, sizeof(*include));

	if (!include)
		return;
	include->route = add_option_dup(&vpninfo->cstp_options, "split-include",
					route, -1);
	include->next = vpninfo->ip_info.split_includes;
	vpninfo->ip_info.split_includes = include;
}

int tc_nlb_prepare(struct tc_nlb *nlb)
{
	return gpst_nlb_prepare(&nlb->vpninfo);
}

/* One probe call at `now`: the length of the request that left, 0 for none,
 * or a negative errno. */
int tc_nlb_send_request(struct tc_nlb *nlb, uint32_t now,
			const unsigned char *random, unsigned char *out,
			int capacity)
{
	ssize_t len;
	int ret;

	tc_now = now;
	tc_random = random;
	ret = gpst_nlb_send_tunnel_request(&nlb->vpninfo);
	tc_random = NULL;
	if (ret < 0)
		return ret;
	len = recv(nlb->peer, out, capacity, 0);
	return len < 0 ? 0 : len;
}

int tc_nlb_take_response(struct tc_nlb *nlb, const unsigned char *buf, int len)
{
	return gpst_nlb_handle_tunnel_response(&nlb->vpninfo, buf, len);
}

/* `buf` ends in a NUL behind its `len` bytes, as gpst_connect() has it. */
int tc_nlb_take_answer(struct tc_nlb *nlb, const char *buf, int len)
{
	return gpst_nlb_handle_ssl_connect_response(&nlb->vpninfo, buf, len);
}

/* gp_nlb.control_state, or -1 when NLB is off. */
int tc_nlb_state(const struct tc_nlb *nlb)
{
	const struct gp_nlb_config *config = &nlb->vpninfo.gp_nlb;

	return config->enabled ? config->control_state : -1;
}

/* The address family of the ESP target, 0 for none, and its bytes. */
int tc_nlb_esp_target(const struct tc_nlb *nlb, unsigned char *address)
{
	const struct openconnect_info *vpninfo = &nlb->vpninfo;

	memcpy(address, vpninfo->esp_magic, sizeof(vpninfo->esp_magic));
	return vpninfo->esp_magic_af == AF_INET ? 4 :
		vpninfo->esp_magic_af == AF_INET6 ? 6 : 0;
}

const char *tc_nlb_ip(const struct tc_nlb *nlb, int family)
{
	const struct oc_ip_info *info = &nlb->vpninfo.ip_info;

	return family == 6 ? info->addr6 : info->addr;
}

const char *tc_nlb_dns(const struct tc_nlb *nlb, int index)
{
	return nlb->vpninfo.ip_info.dns[index];
}

const char *tc_nlb_wins(const struct tc_nlb *nlb, int index)
{
	return nlb->vpninfo.ip_info.nbns[index];
}

const char *tc_nlb_route(const struct tc_nlb *nlb, int index)
{
	const struct oc_split_include *route = nlb->vpninfo.ip_info.split_includes;

	while (route && index--)
		route = route->next;
	return route ? route->route : NULL;
}

const char *tc_nlb_log(const struct tc_nlb *nlb)
{
	return nlb->log ? nlb->log : "";
}
