/* Compile against the exact headers and target ABI used by libpcpnatpmp.
 * Only fixed-width IPv4 inputs and the small result below cross into Rust. */
#include <stddef.h>
#include <string.h>
#include <time.h>
#include "default_config.h"
#include <pcpnatpmp.h>
#include "pcp_client_db.h"
#include "pcp_socket.h"
#ifndef WIN32
#include <arpa/inet.h>
#endif

/* Works with the C mode used by the vendor sources, including MSVC. */
#define EMULEBB_CHECK(name, condition) typedef char check_##name[(condition) ? 1 : -1]

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__DragonFly__) || \
    defined(__NetBSD__) || defined(__OpenBSD__) || defined(__HAIKU__)
#define EMULEBB_IN_LEN 1
EMULEBB_CHECK(length, offsetof(struct sockaddr_in, sin_len) == 0 &&
              sizeof(((struct sockaddr_in *)0)->sin_len) == 1 &&
              sizeof(struct sockaddr_in) <= UINT8_MAX);
#else
#define EMULEBB_IN_LEN 0
#endif
EMULEBB_CHECK(family, offsetof(struct sockaddr_in, sin_family) == EMULEBB_IN_LEN &&
              sizeof(((struct sockaddr_in *)0)->sin_family) == 2 - EMULEBB_IN_LEN);
EMULEBB_CHECK(ipv4, sizeof(((struct sockaddr_in *)0)->sin_addr.s_addr) == 4);
EMULEBB_CHECK(address_width, sizeof(struct in6_addr) == 16 &&
              sizeof(((pcp_flow_info_t *)0)->pcp_server_ip) == 16 &&
              sizeof(((pcp_flow_info_t *)0)->ext_ip) == 16 &&
              sizeof(((pcp_flow_info_t *)0)->int_ip) == 16);
EMULEBB_CHECK(lifetime, (sizeof(time_t) == 4 || sizeof(time_t) == 8) &&
              sizeof(((pcp_flow_info_t *)0)->recv_lifetime_end) == sizeof(time_t));
EMULEBB_CHECK(states, pcp_state_processing == 0 && pcp_state_succeeded == 1 &&
              pcp_state_partial_result == 2 && pcp_state_short_lifetime_error == 3 &&
              pcp_state_failed == 4 && PCP_ERR_ROUTE_MISMATCH == -15);

static struct sockaddr_in ipv4(uint32_t ip, uint16_t port) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
#if EMULEBB_IN_LEN
    address.sin_len = (uint8_t)sizeof(address);
#endif
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = htonl(ip);
    return address;
}

pcp_ctx_t *emulebb_pcp_init(uint8_t discover, uint32_t ip) {
    struct sockaddr_in source = ipv4(ip, 0);
    return pcp_init_for_source(discover, NULL, (struct sockaddr *)&source);
}

int emulebb_pcp_add_server(pcp_ctx_t *ctx, uint32_t ip, uint16_t port,
                           uint32_t source_ip) {
    struct sockaddr_in server = ipv4(ip, port);
    struct sockaddr_in source = ipv4(source_ip, 0);
    return pcp_add_server_for_source(ctx, (struct sockaddr *)&server,
                                     PCP_MAX_SUPPORTED_VERSION, (struct sockaddr *)&source);
}

pcp_flow_t *emulebb_pcp_map(pcp_ctx_t *ctx, uint32_t ip, uint16_t port,
                           uint16_t external_port, uint8_t protocol, uint32_t lifetime) {
    struct sockaddr_in source = ipv4(ip, port);
    struct sockaddr_in external = ipv4(0, external_port);
    return pcp_new_flow(ctx, (struct sockaddr *)&source, NULL,
                        (struct sockaddr *)&external, protocol, lifetime, NULL);
}

int emulebb_pcp_wait(pcp_flow_t *flow, int timeout_ms) {
    return (int)pcp_wait(flow, timeout_ms, 1);
}

/* pcp_flow_info_t exposes neither the response epoch nor its granted
 * duration. Inspect the parser's current message synchronously in the
 * library's flow-change callback, compiled against the very same headers.
 * A timeout can also change state, so never sample ctx->msg after wait. */
typedef void (*emulebb_reply_fn)(void *, uint32_t, uint32_t, uint32_t,
                                uint8_t, uint8_t, uint8_t);

struct emulebb_observer {
    pcp_flow_t *requested;
    emulebb_reply_fn report;
    void *data;
};

static void matched_reply(pcp_flow_t *f, struct sockaddr *src,
                          struct sockaddr *ext, pcp_fstate_e state, void *data) {
    struct emulebb_observer *observer = (struct emulebb_observer *)data;
    pcp_recv_msg_t *msg = &f->ctx->msg;
    pcp_server_t *server = get_pcp_server(f->ctx, f->pcp_server_indx);
    pcp_flow_t *child;
    uint16_t port = 0;
    uint32_t ip, value = 0;
    int map = f->kd.operation == PCP_OPCODE_MAP;
    (void)src;
    (void)ext;
    (void)state;

    /* The native flow key includes the PCP nonce, protocol, internal
     * endpoint and server address. Check the UDP source port as well. */
    if (!server || !msg->pcp_msg_len || msg->recv_version != server->pcp_version ||
        msg->pcp_server_indx != f->pcp_server_indx ||
        memcmp(&msg->kd, &f->kd, sizeof(f->kd)) != 0 ||
        msg->recv_result != f->recv_result || msg->recv_result > UINT8_MAX)
        return;
    pcp_fill_in6_addr(NULL, &port, NULL, (struct sockaddr *)&msg->rcvd_from_addr);
    if (port != server->pcp_port || !IN6_IS_ADDR_V4MAPPED(&f->kd.pcp_server_ip))
        return;
    for (child = observer->requested; child; child = child->next_child) {
        if (child->pcp_server_indx == f->pcp_server_indx)
            break;
    }
    if (!child)
        return;
    if (map) {
        if (child != f)
            return;
        if (msg->recv_result == PCP_RES_SUCCESS) {
            if (f->state != pfs_wait_for_lifetime_renew ||
                msg->assigned_ext_port != f->map_peer.ext_port ||
                memcmp(&msg->assigned_ext_ip, &f->map_peer.ext_ip,
                       sizeof(msg->assigned_ext_ip)) != 0)
                return;
            /* Preserve the vendor's upper bound on 32-bit long targets. */
            if (f->recv_lifetime > msg->received_time)
                value = (uint32_t)(f->recv_lifetime - msg->received_time);
        }
    } else if (msg->recv_version != 0 || f != server->ping_flow_msg ||
               f->kd.operation != NATPMP_OPCODE_ANNOUNCE ||
               msg->pcp_msg_len != sizeof(nat_pmp_announce_resp_t)) {
        return;
    } else {
        memcpy(&value, &msg->assigned_ext_ip.s6_addr[12], sizeof(value));
        value = ntohl(value);
    }
    memcpy(&ip, &f->kd.pcp_server_ip.s6_addr[12], sizeof(ip));
    observer->report(observer->data, ntohl(ip), msg->recv_epoch, value,
                     (uint8_t)msg->recv_version, (uint8_t)msg->recv_result,
                     (uint8_t)map);
}

int emulebb_pcp_wait_observed(pcp_flow_t *flow, int timeout_ms,
                             emulebb_reply_fn report, void *data) {
    struct emulebb_observer observer = {flow, report, data};
    int state;
    pcp_set_flow_change_cb(flow->ctx, matched_reply, &observer);
    state = emulebb_pcp_wait(flow, timeout_ms);
    pcp_set_flow_change_cb(flow->ctx, NULL, NULL);
    return state;
}

/* Do not expose time_t, enum width, in6_addr alignment or native array stride.
 * The Rust side checks the same field offsets and total size. */
struct emulebb_mapping {
    int64_t recv_lifetime_end;
    uint16_t ext_port;
    uint16_t int_port;
    uint8_t result;
    uint8_t pcp_result_code;
    uint8_t pcp_version;
    uint8_t reserved;
    uint8_t pcp_server_ip[16];
    uint8_t ext_ip[16];
    uint8_t int_ip[16];
};

#define EMULEBB_FIELD(field, at) EMULEBB_CHECK(field, offsetof(struct emulebb_mapping, field) == (at))
EMULEBB_FIELD(recv_lifetime_end, 0);
EMULEBB_FIELD(ext_port, 8);
EMULEBB_FIELD(int_port, 10);
EMULEBB_FIELD(result, 12);
EMULEBB_FIELD(pcp_result_code, 13);
EMULEBB_FIELD(pcp_version, 14);
EMULEBB_FIELD(reserved, 15);
EMULEBB_FIELD(pcp_server_ip, 16);
EMULEBB_FIELD(ext_ip, 32);
EMULEBB_FIELD(int_ip, 48);
EMULEBB_CHECK(size, sizeof(struct emulebb_mapping) == 64);

/* Rust over-aligns the buffer where a 32-bit ABI only requires four bytes. */
struct emulebb_alignment {
    char prefix;
    struct emulebb_mapping item;
};
EMULEBB_CHECK(alignment, 8 % offsetof(struct emulebb_alignment, item) == 0);

void emulebb_pcp_copy_info(const pcp_flow_info_t *input, size_t count,
                          struct emulebb_mapping *output) {
    size_t i;
    for (i = 0; i < count; ++i) {
        const pcp_flow_info_t *in = &input[i];
        struct emulebb_mapping *out = &output[i];
        out->recv_lifetime_end = (int64_t)in->recv_lifetime_end;
        out->ext_port = ntohs(in->ext_port);
        out->int_port = ntohs(in->int_port);
        out->result = (uint8_t)in->result;
        out->pcp_result_code = in->pcp_result_code;
        out->pcp_version = in->pcp_version;
        out->reserved = 0;
        memcpy(out->pcp_server_ip, &in->pcp_server_ip, sizeof(out->pcp_server_ip));
        memcpy(out->ext_ip, &in->ext_ip, sizeof(out->ext_ip));
        memcpy(out->int_ip, &in->int_ip, sizeof(out->int_ip));
    }
}
