/* Compile against the exact headers and target ABI used by libpcpnatpmp.
 * Only fixed-width IPv4 inputs and the small result below cross into Rust. */
#include <stddef.h>
#include <string.h>
#include <time.h>
#include <pcpnatpmp.h>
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
