#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <picoquic.h>
#include <picoquic_packet_loop.h>
#include <picosocks.h>
#ifdef BUILD_LOGLIB
#include <autoqlog.h>
#endif
#include <netinet/tcp.h>
#ifdef __linux__
#include <sys/epoll.h>
#endif
#include <signal.h>
#include <stdbool.h>
#include <arpa/nameser.h>
#include <sys/ioctl.h>
#include <sys/param.h>
#include <sys/poll.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <assert.h>
#include <strings.h>
#include <picoquic_internal.h>
#include <slipstream_sockloop.h>

#include "lua-resty-base-encoding-base32.h"
#include "picoquic_config.h"
#include "picoquic_logger.h"
#include "slipstream.h"
#include "slipstream_reply.h"
#include "slipstream_schedule.h"
#include "slipstream_inline_dots.h"
#include "../include/slipstream_server_cc.h"
#include "slipstream_slot.h"
#include "slipstream_utils.h"
#include "SPCDNS/src/dns.h"
#include "SPCDNS/src/mappings.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#include "slipstream_output.h"

volatile sig_atomic_t should_shutdown = 0;

void server_sighandler(int signum) {
    DBG_PRINTF("Signal %d received", signum);
    should_shutdown = 1;
}

char* server_domain_name = NULL;
size_t server_domain_name_len = 0;
char* server_domain_suffix = NULL;
size_t server_domain_suffix_len = 0;
bool server_domain_wildcard = false;
static bool server_stream_logs_enabled = false;
static bool server_packed_queries_enabled = false;

#define SLIPSTREAM_SERVER_CONNECTIONS_DEFAULT 1024u
#define SLIPSTREAM_SERVER_IDLE_MS 60000u
#define SLIPSTREAM_SERVER_CONNECTIONS_MAX 65535u
#define SLIPSTREAM_DNS_SAFE_UDP_PAYLOAD 1232u

#define SERVER_STREAM_LOG(...) \
    do { \
        if (server_stream_logs_enabled) { \
            fprintf(stderr, __VA_ARGS__); \
        } \
    } while (0)

static socklen_t slipstream_sockaddr_len(const struct sockaddr_storage* addr) {
    if (addr->ss_family == AF_INET) {
        return sizeof(struct sockaddr_in);
    }
    if (addr->ss_family == AF_INET6) {
        return sizeof(struct sockaddr_in6);
    }
    return sizeof(struct sockaddr_storage);
}

static const char* slipstream_format_sockaddr(const struct sockaddr_storage* addr, char* buf, size_t buf_len) {
    char host[NI_MAXHOST];
    char service[NI_MAXSERV];
    int ret = getnameinfo((const struct sockaddr*)addr, slipstream_sockaddr_len(addr),
                          host, sizeof(host), service, sizeof(service),
                          NI_NUMERICHOST | NI_NUMERICSERV);
    if (ret != 0) {
        snprintf(buf, buf_len, "unknown");
    } else if (addr->ss_family == AF_INET6) {
        snprintf(buf, buf_len, "[%s]:%s", host, service);
    } else {
        snprintf(buf, buf_len, "%s:%s", host, service);
    }
    return buf;
}

static const char* slipstream_server_event_name(picoquic_call_back_event_t event) {
    switch (event) {
    case picoquic_callback_stateless_reset:
        return "stateless reset";
    case picoquic_callback_close:
        return "connection close";
    case picoquic_callback_application_close:
        return "application close";
    default:
        return "connection event";
    }
}

static uint32_t slipstream_server_max_connections(void) {
    const char* value = getenv("SLIPSTREAM_MAX_CONNECTIONS");
    if (value == NULL || value[0] == '\0') {
        return SLIPSTREAM_SERVER_CONNECTIONS_DEFAULT;
    }

    char* end = NULL;
    errno = 0;
    const unsigned long parsed = strtoul(value, &end, 10);
    if (errno != 0 || *end != '\0' || parsed == 0 ||
        parsed > SLIPSTREAM_SERVER_CONNECTIONS_MAX) {
        fprintf(stderr,
                "Invalid SLIPSTREAM_MAX_CONNECTIONS=%s; using %u\n",
                value, SLIPSTREAM_SERVER_CONNECTIONS_DEFAULT);
        return SLIPSTREAM_SERVER_CONNECTIONS_DEFAULT;
    }
    return (uint32_t)parsed;
}


typedef struct st_slipstream_server_stream_ctx_t {
    struct st_slipstream_server_stream_ctx_t* next_stream;
    struct st_slipstream_server_stream_ctx_t* previous_stream;
    int fd;
    struct st_slipstream_server_ctx_t* owner;
    slipstream_output_t out;
    uint64_t stream_id, bytes_from_upstream, last_send, burst_bytes;
    uint8_t priority;
    short events;
    bool connecting, reading, write_closed;
} slipstream_server_stream_ctx_t;

/* A path id survives path[] reordering. Never share loss windows or MTU
 * ceilings between unrelated resolvers or different QUIC connections. */
typedef struct {
    uint64_t id, sent, lost, spurious;
    size_t ceiling, cap;
    unsigned bad, good;
    bool initialized;
    slipstream_reply_t reply;
} response_path_t;

typedef struct st_slipstream_server_ctx_t {
    picoquic_cnx_t* cnx;
    slipstream_server_stream_ctx_t* first_stream;
    int epoll_fd;
    bool udp_registered;
    uint64_t sweep_deadline, priority_deadline;
    bool upstream_written;
    struct st_slipstream_server_ctx_t* root;
    struct sockaddr_storage upstream_addr;
    uint8_t energy_policy[sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1 + 1 + 4];
    size_t energy_policy_length;
    bool energy_policy_received;
    bool adaptive;
    size_t response_limit;
    response_path_t responses[SLIPSTREAM_MAX_RESOLVER_PATHS];
    struct st_slipstream_server_ctx_t* prev_ctx;
    struct st_slipstream_server_ctx_t* next_ctx;
} slipstream_server_ctx_t;

static void slipstream_server_send_query_pack_capability(picoquic_cnx_t* cnx) {
    const uint8_t control[] = SLIPSTREAM_QUERY_PACK_CONTROL;
    const uint64_t stream_id = picoquic_get_next_local_stream_id(cnx, 1);
    (void)picoquic_add_to_stream(cnx, stream_id, control, sizeof(control) - 1, 1);
}

static void slipstream_server_process_energy_policy(slipstream_server_ctx_t* server_ctx,
                                                    const uint8_t* bytes, size_t length) {
    const size_t policy_size = sizeof(server_ctx->energy_policy);
    if (server_ctx->energy_policy_received || server_ctx->energy_policy_length >= policy_size) {
        return;
    }
    const size_t remaining = policy_size - server_ctx->energy_policy_length;
    const size_t copy_length = length < remaining ? length : remaining;
    memcpy(server_ctx->energy_policy + server_ctx->energy_policy_length, bytes, copy_length);
    server_ctx->energy_policy_length += copy_length;
    if (server_ctx->energy_policy_length < policy_size) {
        return;
    }

    if (memcmp(server_ctx->energy_policy, SLIPSTREAM_ENERGY_POLICY_CONTROL,
               sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1) != 0) {
        server_ctx->energy_policy_length = 0;
        return;
    }
    const size_t profile_offset = sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1;
    const size_t budget_offset = profile_offset + 1;
    const uint8_t profile = server_ctx->energy_policy[profile_offset];
    const uint32_t budget_ms = (uint32_t)server_ctx->energy_policy[budget_offset] |
        ((uint32_t)server_ctx->energy_policy[budget_offset + 1] << 8) |
        ((uint32_t)server_ctx->energy_policy[budget_offset + 2] << 16) |
        ((uint32_t)server_ctx->energy_policy[budget_offset + 3] << 24);
    if (profile > SLIPSTREAM_POWER_ADAPTIVE || budget_ms == 0) {
        server_ctx->energy_policy_length = 0;
        return;
    }
    server_ctx->energy_policy_received = true;
    server_ctx->adaptive = profile == SLIPSTREAM_POWER_ADAPTIVE;
    fprintf(stderr, "Server energy policy received: profile=%u idle-budget-ms=%u\n",
            profile, budget_ms);
}

ssize_t server_encode(void* slot_p, void* callback_ctx, unsigned char** dest_buf, const unsigned char* src_buf, size_t src_buf_len, size_t* segment_len, struct sockaddr_storage* peer_addr, struct sockaddr_storage* local_addr) {
    assert(segment_len == NULL || *segment_len == 0 || *segment_len == src_buf_len);
    slot_t* slot = (slot_t*) slot_p;

#ifdef NOENCODE
    if (src_buf_len > PICOQUIC_MAX_PACKET_SIZE) {
        return -1;
    }
    memcpy(*dest_buf, src_buf, src_buf_len);
    memcpy(peer_addr, &slot->peer_addr, sizeof(struct sockaddr_storage));
    memcpy(local_addr, &slot->local_addr, sizeof(struct sockaddr_storage));
    return src_buf_len;
#endif

    dns_query_t *query = (dns_query_t *) slot->dns_decoded;
    dns_txt_t answer_txt;
    dns_answer_t edns = {0};
    edns.opt.name = ".";
    edns.opt.type = RR_OPT;
    edns.opt.class = CLASS_UNKNOWN;
    edns.opt.ttl = 0;
    edns.opt.udp_payload = SLIPSTREAM_DNS_SAFE_UDP_PAYLOAD;

    dns_query_t response = {0};
    response.id = query->id;
    response.query = false;
    response.opcode = OP_QUERY;
    response.aa = true;
    response.rd = query->rd;
    response.cd = query->cd;
    response.rcode = slot->error;
    response.qdcount = 1;
    response.questions = query->questions;

    if (src_buf_len > 0) {
        const dns_question_t *question = &query->questions[0];
        answer_txt.name = question->name;
        answer_txt.type = question->type;
        answer_txt.class = question->class;
        answer_txt.ttl = 60;
        answer_txt.text = (char *)src_buf;
        answer_txt.len = src_buf_len;

        response.ancount = 1;
        response.answers = (dns_answer_t *)&answer_txt;
    } else {
        if (slot->error == RCODE_OKAY && !slot->dns_nodata) {
            response.rcode = RCODE_NAME_ERROR;
        }
    }

    response.arcount = 1;
    response.additional = &edns;

    dns_packet_t* packet = (dns_packet_t*)*dest_buf;
    size_t packet_len = MAX_UDP_PACKET_SIZE;
    dns_rcode_t rc = dns_encode(packet, &packet_len, &response);
    if (rc != RCODE_OKAY) {
        DBG_PRINTF("dns_encode() = (%d) %s", rc, dns_rcode_text(rc));
        return -1;
    }
    if (packet_len > SLIPSTREAM_DNS_SAFE_UDP_PAYLOAD) {
        DBG_PRINTF("encoded DNS response too large: %zu", packet_len);
        return -1;
    }
    *dest_buf = (unsigned char*)packet;

    memcpy(peer_addr, &slot->peer_addr, sizeof(struct sockaddr_storage));
    memcpy(local_addr, &slot->local_addr, sizeof(struct sockaddr_storage));

    return packet_len;
}

static uint16_t slipstream_server_response_payload_limit(const char* qname) {
    /* Header + question type/class + compressed TXT owner/fixed fields. The
     * decoded names are absolute, and their DNS wire form is strlen() + 1. */
    const size_t qname_wire_len = strlen(qname) + 1;
    const size_t fixed_overhead = 12 + qname_wire_len + 4 + 2 + 10 + 11;
    if (fixed_overhead >= SLIPSTREAM_DNS_SAFE_UDP_PAYLOAD) {
        return 0;
    }

    size_t payload = SLIPSTREAM_DNS_SAFE_UDP_PAYLOAD - fixed_overhead;
    while (payload + (payload + 254) / 255 + fixed_overhead >
           SLIPSTREAM_DNS_SAFE_UDP_PAYLOAD) {
        payload--;
    }
    return (uint16_t)payload;
}

static ssize_t slipstream_server_encoded_prefix_len(const char* qname) {
    size_t q_len = strlen(qname);
    size_t q_end = q_len;
    if (q_end > 0 && qname[q_end - 1] == '.') {
        q_end--;
    }

    if (server_domain_suffix == NULL || q_end < server_domain_suffix_len) {
        return -1;
    }

    const size_t suffix_start = q_end - server_domain_suffix_len;
    if ((suffix_start > 0 && qname[suffix_start - 1] != '.') ||
        strncasecmp(qname + suffix_start, server_domain_suffix, server_domain_suffix_len) != 0) {
        return -1;
    }

    if (suffix_start == 0) {
        return server_domain_wildcard ? -1 : 0;
    }
    if (!server_domain_wildcard) {
        return (ssize_t)(suffix_start - 1);
    }

    const size_t dot_before_suffix = suffix_start - 1;
    size_t wildcard_start = dot_before_suffix;
    while (wildcard_start > 0 && qname[wildcard_start - 1] != '.') {
        wildcard_start--;
    }

    if (wildcard_start == dot_before_suffix) {
        return -1;
    }

    return wildcard_start == 0 ? 0 : (ssize_t)(wildcard_start - 1);
}

ssize_t server_decode(void* slot_p, void* callback_ctx, unsigned char** dest_buf, const unsigned char* src_buf, size_t src_buf_len, struct sockaddr_storage *peer_addr, struct sockaddr_storage *local_addr) {
    slot_t* slot = slot_p;

    memcpy(&slot->peer_addr, peer_addr, sizeof(struct sockaddr_storage));
    sockaddr_dummy(peer_addr);
    memcpy(&slot->local_addr, local_addr, sizeof(struct sockaddr_storage));

#ifdef NODECODE
    if (src_buf_len > PICOQUIC_MAX_PACKET_SIZE) {
        slot->error = RCODE_FORMAT_ERROR;
        return 0;
    }
    memcpy(*dest_buf, src_buf, src_buf_len);
    return src_buf_len;
#endif

    size_t packet_len = sizeof(slot->dns_decoded);
    dns_decoded_t* packet = slot->dns_decoded;
    const dns_rcode_t rc = dns_decode(packet, &packet_len, (const dns_packet_t*) src_buf, src_buf_len);
    if (rc != RCODE_OKAY) {
        DBG_PRINTF("dns_decode() = (%d) %s", rc, dns_rcode_text(rc));
        slot->error = RCODE_FORMAT_ERROR;
        return 0;
    }

    const dns_query_t *query = (dns_query_t*) packet;
    if (!query->query) {
        DBG_PRINTF("dns record is not a query", NULL);
        slot->error = RCODE_FORMAT_ERROR;
        return 0;
    }

    if (query->qdcount != 1) {
        DBG_PRINTF("dns record should contain exactly one query", NULL);
        slot->error = RCODE_FORMAT_ERROR;
        return 0;
    }

    const dns_question_t *question = &query->questions[0];
    const ssize_t data_len = slipstream_server_encoded_prefix_len(question->name);
    if (data_len < 0) {
        slot->error = RCODE_NAME_ERROR;
        return 0;
    }
    /* QNAME minimization probes the delegated zone and intermediate labels
     * before asking for TXT. NXDOMAIN here cuts off the entire subtree. */
    if (query->opcode == OP_QUERY && question->class == CLASS_IN &&
        (question->type == RR_A || question->type == RR_AAAA || question->type == RR_NS)) {
        slot->dns_nodata = true;
        return 0;
    }
    if (question->type != RR_TXT || data_len == 0) {
        slot->error = RCODE_NAME_ERROR;
        return 0;
    }
    slot->response_payload_limit = slipstream_server_response_payload_limit(question->name);
    if (slot->response_payload_limit == 0) {
        slot->error = RCODE_SERVER_FAILURE;
        return 0;
    }

    char data_buf[data_len + 1];
    memcpy(data_buf, question->name, data_len);
    data_buf[data_len] = '\0';
    const size_t encoded_len = slipstream_inline_undotify(data_buf, data_len);

    const size_t decoded_len = b32_decode((char*)*dest_buf, data_buf, encoded_len, false);
    if (decoded_len == (size_t) -1) {
        DBG_PRINTF("error decoding base32: %lu", decoded_len);
        slot->error = RCODE_SERVER_FAILURE;
        return 0;
    }

    return decoded_len;
}

static int watch_upstream(slipstream_server_stream_ctx_t* stream) {
    short events = stream->reading || stream->connecting ? 0 : POLLIN;
    if (stream->connecting || stream->out.pending != 0) events |= POLLOUT;
    if (stream->events == events) return 0;
#ifdef __linux__
    struct epoll_event event = {0};
    event.data.ptr = stream;
    if (events & POLLIN) event.events |= EPOLLIN;
    if (events & POLLOUT) event.events |= EPOLLOUT;
    int op = !events ? EPOLL_CTL_DEL : stream->events ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
    if (epoll_ctl(stream->owner->epoll_fd, op, stream->fd, &event) < 0) return -1;
#endif
    stream->events = events;
    return 0;
}

static slipstream_server_stream_ctx_t* slipstream_server_create_stream_ctx(
    slipstream_server_ctx_t* server, uint64_t id) {
    slipstream_server_stream_ctx_t* stream = calloc(1, sizeof(*stream));
    if (stream == NULL) return NULL;
    stream->owner = server;
    stream->stream_id = id;
    stream->fd = socket(server->upstream_addr.ss_family, SOCK_STREAM, 0);
    if (stream->fd < 0) goto fail;
    int flags = fcntl(stream->fd, F_GETFL);
    if (flags < 0 || fcntl(stream->fd, F_SETFL, flags | O_NONBLOCK) < 0) goto fail;
    int on = 1;
    (void)setsockopt(stream->fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    if (connect(stream->fd, (struct sockaddr*)&server->upstream_addr,
                slipstream_sockaddr_len(&server->upstream_addr)) < 0) {
        if (errno != EINPROGRESS) goto fail;
        stream->connecting = true;
        stream->out.deadline = picoquic_current_time() + 15000000;
    }
    if (watch_upstream(stream) != 0) goto fail;
    stream->next_stream = server->first_stream;
    if (stream->next_stream) stream->next_stream->previous_stream = stream;
    server->first_stream = stream;
    return stream;
fail:
    if (stream->fd >= 0) close(stream->fd);
    free(stream);
    return NULL;
}

static void slipstream_server_free_stream_context(slipstream_server_ctx_t* server,
        slipstream_server_stream_ctx_t* stream, const char* reason) {
    SERVER_STREAM_LOG("Server stream closed: id=%llu reason=%s sent=%llu received=%llu\n",
        (unsigned long long)stream->stream_id, reason, (unsigned long long)stream->out.delivered,
        (unsigned long long)stream->bytes_from_upstream);
    if (stream->previous_stream) stream->previous_stream->next_stream = stream->next_stream;
    else server->first_stream = stream->next_stream;
    if (stream->next_stream) stream->next_stream->previous_stream = stream->previous_stream;
    picoquic_unlink_app_stream_ctx(server->cnx, stream->stream_id);
    close(stream->fd); /* also removes this fd from epoll */
    free_queue(&stream->out);
    free(stream);
}

static void abort_upstream(slipstream_server_stream_ctx_t* stream, const char* reason) {
    slipstream_server_ctx_t* server = stream->owner;
    uint64_t id = stream->stream_id;
    slipstream_server_free_stream_context(server, stream, reason);
    (void)picoquic_stop_sending(server->cnx, id, SLIPSTREAM_FILE_CANCEL_ERROR);
    (void)picoquic_reset_stream(server->cnx, id, SLIPSTREAM_FILE_CANCEL_ERROR);
}

static int forward_upstream(slipstream_server_stream_ctx_t* stream, const uint8_t* data, size_t length) {
    if (stream->connecting) return length ? queue_bytes(&stream->out, data, length) : 0;
    if (flush_tcp(&stream->out, stream->owner->cnx, stream->stream_id, stream->fd, data, length)) return -1;
    if (stream->out.fin && !stream->out.pending && !stream->write_closed) {
        stream->write_closed = true;
        (void)shutdown(stream->fd, SHUT_WR);
    }
    return watch_upstream(stream);
}

static void upstream_ready(slipstream_server_stream_ctx_t* stream, bool readable) {
    if (stream->connecting) {
        int error = 0;
        socklen_t len = sizeof(error);
        if (getsockopt(stream->fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0 || error) {
            abort_upstream(stream, "connect failed");
            return;
        }
        stream->connecting = false;
        stream->out.deadline = 0;
    }
    if (readable && !stream->reading) {
        stream->reading = true;
        if (picoquic_mark_active_stream(stream->owner->cnx, stream->stream_id, 1, stream)) {
            abort_upstream(stream, "stream unavailable");
            return;
        }
    }
    if (forward_upstream(stream, NULL, 0)) abort_upstream(stream, "upstream write failed");
}

/* Called between packet batches. There is only one loop and one owner for
 * each fd. No queued pointers outlive the batch or cross threads. */
static int wait_upstream(slipstream_server_ctx_t* root, int udp, int timeout_ms) {
#ifdef __linux__
    if (!root->udp_registered) {
        struct epoll_event event = { .events = EPOLLIN, .data.ptr = NULL };
        if (epoll_ctl(root->epoll_fd, EPOLL_CTL_ADD, udp, &event) < 0) return -1;
        root->udp_registered = true;
    }
    struct epoll_event events[64];
    int count = epoll_wait(root->epoll_fd, events, 64, timeout_ms);
    if (count < 0) return errno == EINTR ? 0 : -1;
    for (int i = 0; i < count; ++i) {
        if (events[i].data.ptr) upstream_ready(events[i].data.ptr,
            (events[i].events & (EPOLLIN | EPOLLERR | EPOLLHUP)) != 0);
    }
#else
    size_t count = 1;
    for (slipstream_server_ctx_t* c = root->next_ctx; c; c = c->next_ctx)
        for (slipstream_server_stream_ctx_t* s = c->first_stream; s; s = s->next_stream)
            if (s->events) count++;
    struct pollfd* fds = calloc(count, sizeof(*fds));
    slipstream_server_stream_ctx_t** streams = calloc(count, sizeof(*streams));
    if (!fds || !streams) { free(fds); free(streams); return -1; }
    fds[0] = (struct pollfd){ .fd = udp, .events = POLLIN };
    size_t i = 1;
    for (slipstream_server_ctx_t* c = root->next_ctx; c; c = c->next_ctx) {
        for (slipstream_server_stream_ctx_t* s = c->first_stream; s; s = s->next_stream) {
            if (!s->events) continue;
            streams[i] = s;
            fds[i++] = (struct pollfd){ .fd = s->fd, .events = s->events };
        }
    }
    int ready = poll(fds, count, timeout_ms);
    int failed = ready < 0 && errno != EINTR;
    if (ready > 0) for (i = 1; i < count; ++i) {
        if (fds[i].revents) upstream_ready(streams[i], (fds[i].revents & (POLLIN|POLLERR|POLLHUP)) != 0);
    }
    free(streams);
    free(fds);
    if (failed) return -1;
#endif
    return 0;
}

static void slipstream_server_free_context(slipstream_server_ctx_t* server_ctx) {
    slipstream_server_stream_ctx_t* stream_ctx;
    while ((stream_ctx = server_ctx->first_stream) != NULL) {
        slipstream_server_free_stream_context(server_ctx, stream_ctx, "connection close");
    }
    if (server_ctx->prev_ctx) {
        server_ctx->prev_ctx->next_ctx = server_ctx->next_ctx;
    }
    if (server_ctx->next_ctx) {
        server_ctx->next_ctx->prev_ctx = server_ctx->prev_ctx;
    }
    free(server_ctx);
}

static response_path_t* response_window(slipstream_server_ctx_t* server, picoquic_path_t* path) {
    picoquic_cnx_t* cnx = server->cnx;
    response_path_t* window = NULL;
    for (size_t i = 0; i < SLIPSTREAM_MAX_RESOLVER_PATHS; ++i) {
        response_path_t* candidate = &server->responses[i];
        if (candidate->initialized && candidate->id == path->unique_path_id) {
            window = candidate;
            break;
        }
        if (!candidate->initialized || picoquic_get_path_id_from_unique(cnx, candidate->id) < 0)
            window = candidate;
    }
    if (window && (!window->initialized || window->id != path->unique_path_id)) {
        *window = (response_path_t){ .id = path->unique_path_id, .initialized = true,
            .sent = picoquic_get_sequence_number(cnx, path, picoquic_packet_context_application),
            .lost = path->nb_losses_found, .spurious = path->nb_spurious };
    }
    return window;
}

static size_t adaptive_reply_limit(picoquic_cnx_t* cnx, int pi, uint64_t now, size_t room) {
    slipstream_server_ctx_t* server = picoquic_get_callback_context(cnx);
    if (!server || server->cnx != cnx || !server->adaptive || cnx->cnx_state != picoquic_state_ready ||
        pi < 0 || pi >= cnx->nb_paths) return SS_REPLY_BASE;
    picoquic_path_t* path = cnx->path[pi];
    if (!path->challenge_verified || path->path_is_demoted || path->challenge_failed) return SS_REPLY_BASE;
    response_path_t* window = response_window(server, path);
    if (!window) return SS_REPLY_BASE;
    if (window->cap) return window->cap;
    slipstream_reply_t* r = &window->reply;
    size_t old = r->accepted, probe = r->probe;
    /* Do not run size trials across strongly asymmetric paths. Their ACK
     * clocks can be several windows apart, distorting short rate samples. */
    bool uneven = false;
    if (!r->probe && r->accepted < server->response_limit && now >= r->retry_at) {
        for (int j = 0; j < cnx->nb_paths; ++j) {
            picoquic_path_t* peer = cnx->path[j];
            if (j == pi || !peer->challenge_verified || peer->path_is_demoted || peer->path_is_standby ||
                !peer->rtt_sample) continue;
            if (!slipstream_poll_pair_ok(path->smoothed_rtt, peer->smoothed_rtt)) {
                uneven = true;
                break;
            }
        }
    }
    size_t limit = slipstream_reply_budget(r, now,
        picoquic_get_sequence_number(cnx, path, picoquic_packet_context_application),
        path->delivered, path->nb_losses_found, path->send_mtu, path->send_mtu_max_tried,
        room, server->response_limit, path->smoothed_rtt,
        uneven || path->nb_retransmit || path->mtu_probe_sent || path->path_is_standby);
    if (old != r->accepted || probe != r->probe)
        SERVER_STREAM_LOG("Server reply path=%llu accepted=%zu probe=%zu mtu=%zu\n",
            (unsigned long long)window->id, r->accepted, r->probe, path->send_mtu);
    /* Reset only a failed elevated trial, once the cooldown has expired
     * and a new busy window justifies another PMTU probe. */
    if (!probe && r->probe && path->send_mtu_max_tried >= SS_REPLY_BASE)
        path->send_mtu_max_tried = 0;
    /* A delayed ACK for an old probe cannot reopen a rejected step. */
    if (path->send_mtu > limit && !r->probe) {
        path->send_mtu = limit;
        path->send_mtu_max_tried = limit;
    }
    return limit;
}

static void update_response_limits(slipstream_server_ctx_t* server) {
    picoquic_cnx_t* cnx = server->cnx;
    if (!server->adaptive || cnx->cnx_state != picoquic_state_ready) return;
    for (int pi = 0; pi < cnx->nb_paths; ++pi) {
        picoquic_path_t* path = cnx->path[pi];
        if (!path->challenge_verified || path->path_is_demoted) continue;
        response_path_t* window = response_window(server, path);
        if (!window) continue;
        uint64_t sent = picoquic_get_sequence_number(cnx, path, picoquic_packet_context_application);
        uint64_t lost = path->nb_losses_found;
        uint64_t spurious = path->nb_spurious;
        if (sent < window->sent ||
            lost < window->lost || spurious < window->spurious) {
            *window = (response_path_t){ .id = path->unique_path_id, .initialized = true,
                .sent = sent, .lost = lost, .spurious = spurious };
            continue;
        }
        /* Only restore a size already demonstrated by QUIC PMTU discovery.
         * The per-query EDNS/QNAME budget in the socket loop still applies. */
        if (!window->cap)
            window->ceiling = MIN((size_t)path->send_mtu, server->response_limit);
        if (window->ceiling <= 512 || sent - window->sent < 32) continue;
        uint64_t losses = lost - window->lost;
        uint64_t reordered = spurious - window->spurious;
        uint64_t permille = losses > reordered ? 1000 * (losses - reordered) / (sent - window->sent) : 0;
        window->sent = sent;
        window->lost = lost;
        window->spurious = spurious;
        window->bad = permille >= 120 ? window->bad + 1 : 0;
        window->good = permille <= 20 ? window->good + 1 : 0;
        size_t target = window->cap ? window->cap : window->ceiling;
        if (window->bad >= 2) {
            if (window->reply.accepted && target > SS_REPLY_BASE) {
                target = window->ceiling = SS_REPLY_BASE;
                slipstream_reply_reset(&window->reply, picoquic_current_time(), target);
            } else target = MAX(512u, target - target / 8);
            window->bad = 0;
        } else if (window->cap && window->good >= 5) {
            target = MIN(window->ceiling, target + 32);
            window->good = 0;
        } else if (!window->cap) continue;
        window->cap = target < window->ceiling ? target : 0;
        if (path->send_mtu != target) {
            SERVER_STREAM_LOG("Server response MTU path=%llu bytes=%zu loss_permille=%llu\n",
                (unsigned long long)window->id, target, (unsigned long long)permille);
            path->send_mtu = target;
            path->send_mtu_max_tried = target;
            path->mtu_probe_sent = 0;
        }
    }
}

static void apply_stream_priorities(slipstream_server_ctx_t* root, uint64_t now) {
    for (slipstream_server_ctx_t* c = root->next_ctx; c; c = c->next_ctx) {
        if (!c->adaptive || now < c->priority_deadline) continue;
        c->priority_deadline = UINT64_MAX;
        for (slipstream_server_stream_ctx_t* s = c->first_stream; s; s = s->next_stream) {
            if (s->last_send && now >= s->last_send + 500000) s->burst_bytes = 0;
            uint8_t wanted = s->burst_bytes >= 16384 ? 4 : 2;
            if (wanted == 4) c->priority_deadline = MIN(c->priority_deadline, s->last_send + 500000);
            if (wanted != s->priority && picoquic_set_stream_priority(c->cnx, s->stream_id, wanted) == 0)
                s->priority = wanted;
        }
    }
}

int slipstream_server_sockloop_callback(picoquic_quic_t* quic, picoquic_packet_loop_cb_enum cb_mode,
                                   void* callback_ctx, void* callback_arg) {
    slipstream_server_ctx_t* default_ctx = callback_ctx;
    if (cb_mode == picoquic_packet_loop_after_receive) {
#ifdef __linux__
        /* Data forwarded during this DNS batch can already have an answer.
         * Drain ready TCP events without waiting for another DNS round trip. */
        if (default_ctx->upstream_written) {
            default_ctx->upstream_written = false;
            return wait_upstream(default_ctx, ((picoquic_socket_ctx_t*)callback_arg)->fd, 0);
        }
#endif
        return 0;
    }
    if (cb_mode == picoquic_packet_loop_before_select) {
        if (should_shutdown) return -1;
        /* Only connection-bound responses can be matched to DNS questions.
         * Unlike the generic QUIC loop we never send from the stateless queue.
         * Release unmatched entries, never route them to a later DNS client. */
        picoquic_stateless_packet_t* unmatched;
        while ((unmatched = picoquic_dequeue_stateless_packet(quic)) != NULL)
            picoquic_delete_stateless_packet(unmatched);
        apply_stream_priorities(default_ctx, picoquic_current_time());
        /* DNS is request-driven: a cancelled handshake or vanished client
         * never calls prepare_packet again. Reap only between packet batches. */
        uint64_t now = picoquic_current_time();
        if (now >= default_ctx->sweep_deadline) {
            default_ctx->sweep_deadline = now + 1000000;
            unsigned expired = 0, abandoned = 0;
            for (picoquic_cnx_t* c = picoquic_get_first_cnx(quic); c != NULL;) {
                picoquic_cnx_t* next = picoquic_get_next_cnx(c);
                /* A DNS server has no independent send timer. Bound ownership
                 * even before transport parameters are negotiated, or when the
                 * peer never returns. Do not refresh half-open sessions on PTO. */
                bool pending = c->is_half_open;
                uint64_t since = pending ? c->start_time : c->latest_receive_time;
                uint64_t limit = pending ? PICOQUIC_MICROSEC_HANDSHAKE_MAX :
                    SLIPSTREAM_SERVER_IDLE_MS * 1000ull;
                if (c->cnx_state == picoquic_state_disconnected) {
                    picoquic_delete_cnx(c);
                } else if (now >= since && now - since >= limit) {
                    if (pending) abandoned++; else expired++;
                    picoquic_delete_cnx(c);
                }
                c = next;
            }
            if (expired || abandoned)
                fprintf(stderr, "SStream cleanup idle=%u unfinished=%u remaining=%u pending=%u\n",
                    expired, abandoned, picoquic_current_number_connections(quic), quic->current_number_half_open);
            for (slipstream_server_ctx_t* c = default_ctx->next_ctx; c; c = c->next_ctx) {
                update_response_limits(c);
                for (slipstream_server_stream_ctx_t* s = c->first_stream; s;) {
                    slipstream_server_stream_ctx_t* next = s->next_stream;
                    if (s->out.deadline && now >= s->out.deadline) abort_upstream(s, "TCP timeout");
                    s = next;
                }
            }
        }
        if (wait_upstream(default_ctx, ((picoquic_socket_ctx_t*)callback_arg)->fd, 1000) != 0) {
            perror("SStream I/O wait");
            return -1;
        }
    }
    return 0;
}

int slipstream_server_callback(picoquic_cnx_t* cnx,
                               uint64_t stream_id, uint8_t* bytes, size_t length,
                               picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* v_stream_ctx) {
    int ret = 0;
    slipstream_server_ctx_t* server_ctx = (slipstream_server_ctx_t*)callback_ctx;
    slipstream_server_stream_ctx_t* stream_ctx = (slipstream_server_stream_ctx_t*)v_stream_ctx;

    if (callback_ctx == NULL) return 0;
    if (callback_ctx == picoquic_get_default_callback_context(picoquic_get_quic_ctx(cnx))) {
        /* Some attempts expire before their first application callback. */
        if (fin_or_event == picoquic_callback_close || fin_or_event == picoquic_callback_application_close ||
            fin_or_event == picoquic_callback_stateless_reset) return 0;
        server_ctx = (slipstream_server_ctx_t*)malloc(sizeof(slipstream_server_ctx_t));
        if (server_ctx == NULL) {
            picoquic_close(cnx, PICOQUIC_ERROR_MEMORY);
            return -1;
        }
        slipstream_server_ctx_t* d_ctx = picoquic_get_default_callback_context(picoquic_get_quic_ctx(cnx));
        *server_ctx = *d_ctx;
        server_ctx->cnx = cnx;
        server_ctx->root = d_ctx;
        picoquic_set_callback(cnx, slipstream_server_callback, server_ctx);
        if (d_ctx->next_ctx != NULL) d_ctx->next_ctx->prev_ctx = server_ctx;
        server_ctx->next_ctx = d_ctx->next_ctx;
        server_ctx->prev_ctx = d_ctx;
        d_ctx->next_ctx = server_ctx;
        struct sockaddr* peer_addr = NULL;
        picoquic_get_peer_addr(cnx, &peer_addr);
        char peer_text[NI_MAXHOST + NI_MAXSERV + 8];
        if (peer_addr != NULL) {
            struct sockaddr_storage peer_storage = {0};
            if (peer_addr->sa_family == AF_INET) {
                memcpy(&peer_storage, peer_addr, sizeof(struct sockaddr_in));
            } else if (peer_addr->sa_family == AF_INET6) {
                memcpy(&peer_storage, peer_addr, sizeof(struct sockaddr_in6));
            }
            fprintf(stderr, "Server QUIC connection created: peer=%s\n",
                    slipstream_format_sockaddr(&peer_storage, peer_text, sizeof(peer_text)));
        } else {
            fprintf(stderr, "Server QUIC connection created: peer=unknown\n");
        }
    }

    switch (fin_or_event) {
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
        if (stream_ctx == NULL) {
            if ((stream_id & 3) == 2) {
                if (length > 0) {
                    slipstream_server_process_energy_policy(server_ctx, bytes, length);
                }
                return 0;
            }
            /* Late frames after EOF or a failed connect cannot reopen TCP.
             * Do not cancel the response while its FIN is still in flight. */
            picoquic_stream_head_t* head = picoquic_find_stream(cnx, stream_id);
            if (!head || head->fin_sent || head->reset_requested) return 0;
            stream_ctx = slipstream_server_create_stream_ctx(server_ctx, stream_id);
            if (stream_ctx == NULL || picoquic_set_app_stream_ctx(cnx, stream_id, stream_ctx) != 0) {
                if (stream_ctx != NULL) {
                    slipstream_server_free_stream_context(server_ctx, stream_ctx, "stream setup failure");
                }
                (void)picoquic_reset_stream(cnx, stream_id, SLIPSTREAM_INTERNAL_ERROR);
                return 0;
            }
        }
        if (fin_or_event == picoquic_callback_stream_fin) stream_ctx->out.fin = true;
        if (forward_upstream(stream_ctx, bytes, length)) abort_upstream(stream_ctx, "TCP queue or send failure");
        else if (length && !stream_ctx->out.pending) server_ctx->root->upstream_written = true;
        break;
    case picoquic_callback_stop_sending:
    case picoquic_callback_stream_reset:
        if (stream_ctx != NULL) {
            SERVER_STREAM_LOG("Server stream reset: id=%llu fd=%d\n",
                              (unsigned long long)stream_id, stream_ctx->fd);
            slipstream_server_free_stream_context(server_ctx, stream_ctx, "stream reset");
            picoquic_reset_stream(cnx, stream_id, SLIPSTREAM_FILE_CANCEL_ERROR);
        }
        break;
    case picoquic_callback_stateless_reset:
    case picoquic_callback_close:
    case picoquic_callback_application_close: {
        fprintf(stderr, "Server QUIC %s received\n", slipstream_server_event_name(fin_or_event));
        picoquic_set_callback(cnx, NULL, NULL);
        slipstream_server_free_context(server_ctx);
        break;
    }
    case picoquic_callback_prepare_to_send: {
        if (!stream_ctx || !length) {
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, stream_ctx != NULL);
            break;
        }
        uint8_t data[PICOQUIC_MAX_PACKET_SIZE];
        ssize_t n;
        do {
            n = recv(stream_ctx->fd, data, MIN(length, sizeof(data)), MSG_DONTWAIT);
        } while (n < 0 && errno == EINTR);
        if (n > 0) {
            uint8_t* buffer = picoquic_provide_stream_data_buffer(bytes, (size_t)n, 0, 1);
            if (!buffer) return -1;
            memcpy(buffer, data, (size_t)n);
            stream_ctx->bytes_from_upstream += (size_t)n;
            if (server_ctx->adaptive) {
                uint64_t now = picoquic_current_time();
                if (now > stream_ctx->last_send + 500000) stream_ctx->burst_bytes = 0;
                stream_ctx->last_send = now;
                if (stream_ctx->burst_bytes < 16384) {
                    stream_ctx->burst_bytes += (size_t)n;
                    if (stream_ctx->burst_bytes >= 16384) server_ctx->priority_deadline = 0;
                }
            }
        } else if (n == 0) {
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 1, 0);
            slipstream_server_free_stream_context(server_ctx, stream_ctx, "upstream eof");
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, 0);
            stream_ctx->reading = false;
            if (watch_upstream(stream_ctx)) abort_upstream(stream_ctx, "watch failed");
        } else {
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, 0);
            abort_upstream(stream_ctx, "read failed");
        }
        break;
    }
    case picoquic_callback_almost_ready:
        fprintf(stderr, "Server QUIC connection almost ready\n");
        break;
    case picoquic_callback_ready:
        fprintf(stderr, "Server QUIC connection ready\n");
        if (server_packed_queries_enabled) {
            slipstream_server_send_query_pack_capability(cnx);
        }
        break;
    default:
        break;
    }
    return ret;
}

int picoquic_slipstream_server(int server_port, bool listen_ipv6, int mtu, const char* server_cert, const char* server_key,
                               struct sockaddr_storage* target_address, const char* domain_name,
                               const char* listen_ipv4) {
    int ret = 0;
    uint64_t current_time = 0;
    struct sockaddr_in local = {0};
    if (listen_ipv4 != NULL) {
        if (listen_ipv6 || inet_pton(AF_INET, listen_ipv4, &local.sin_addr) != 1) {
            fprintf(stderr, "--dns-listen-ipv4 requires a numeric IPv4 address and cannot be used with IPv6\n");
            return -1;
        }
        local.sin_family = AF_INET;
        local.sin_port = htons((uint16_t)server_port);
    }
    slipstream_server_ctx_t default_context = {0};
    server_stream_logs_enabled = getenv("SLIPSTREAM_SERVER_STREAM_LOGS") != NULL;
    server_packed_queries_enabled = getenv("SLIPSTREAM_DISABLE_PACKED_QUERIES") == NULL;
    const uint32_t max_connections = slipstream_server_max_connections();
    if (mtu > SLIPSTREAM_SERVER_MTU_MAX) {
        fprintf(stderr, "Server MTU %d is too large for DNS TXT responses; using %d\n", mtu, SLIPSTREAM_SERVER_MTU_MAX);
        mtu = SLIPSTREAM_SERVER_MTU_MAX;
    }
    const char* setting = getenv("SSTREAM_ADAPTIVE_MTU");
    bool step_mtu = setting && strcmp(setting, "1") == 0 && mtu > SS_REPLY_BASE;
    if (step_mtu && mtu > SS_REPLY_MAX) mtu = SS_REPLY_MAX;
    default_context.response_limit = (size_t)mtu;
    const int initial_mtu = mtu < SLIPSTREAM_SERVER_MTU_INITIAL ? mtu : SLIPSTREAM_SERVER_MTU_INITIAL;
    const int mtu_probe_ceiling = mtu + (listen_ipv6 ? 48 : 28);

    memcpy(&default_context.upstream_addr, target_address, sizeof(struct sockaddr_storage));

    if (strncmp(domain_name, "*.", 2) == 0 && domain_name[2] == '\0') {
        fprintf(stderr, "Wildcard domain must include a suffix, for example *.meowda.space\n");
        return -1;
    }

    server_domain_name = strdup(domain_name);
    server_domain_name_len = strlen(domain_name);
    server_domain_wildcard = strncmp(server_domain_name, "*.", 2) == 0;
    server_domain_suffix = server_domain_wildcard ? server_domain_name + 2 : server_domain_name;
    server_domain_suffix_len = strlen(server_domain_suffix);

    char upstream_text[NI_MAXHOST + NI_MAXSERV + 8];
    fprintf(stderr,
            "Server starting: listen=%s:%d domain=%s%s target=%s mtu-initial=%d mtu-max=%d connections=%u cid-len=%d pmtud=required packed-queries=%s cert=%s key=%s\n",
            listen_ipv4 != NULL ? listen_ipv4 : (listen_ipv6 ? "[::]" : "0.0.0.0"), server_port, domain_name,
            server_domain_wildcard ? " (wildcard one-label subdomains)" : "",
            slipstream_format_sockaddr(target_address, upstream_text, sizeof(upstream_text)),
            initial_mtu, mtu, max_connections, SLIPSTREAM_CONNECTION_ID_LEN,
            server_packed_queries_enabled ? "on" : "off", server_cert, server_key);

    picoquic_quic_config_t config;
    picoquic_config_init(&config);
    config.nb_connections = max_connections;
    /* Zero on both peers negotiates UINT64_MAX in picoquic. Advertise the
     * server's actual inactivity limit so the peer can also expire a path. */
    config.idle_timeout = SLIPSTREAM_SERVER_IDLE_MS;
    config.server_cert_file = server_cert;
    config.server_key_file = server_key;
#ifdef BUILD_LOGLIB
    config.qlog_dir = SLIPSTREAM_QLOG_DIR;
#endif
    config.server_port = server_port;
    config.mtu_max = mtu_probe_ceiling;
    config.initial_send_mtu_ipv4 = initial_mtu;
    config.initial_send_mtu_ipv6 = initial_mtu;
    config.cnx_id_length = SLIPSTREAM_CONNECTION_ID_LEN;
    config.multipath_option = 1;
    config.use_long_log = 0;
    config.do_preemptive_repeat = 1;
    config.disable_port_blocking = 1;
    config.enable_sslkeylog = getenv("SSLKEYLOGFILE") != NULL;
    config.alpn = SLIPSTREAM_ALPN;

    current_time = picoquic_current_time();
    picoquic_quic_t* quic = picoquic_create_and_configure(&config, slipstream_server_callback, &default_context, current_time, NULL);
    if (quic == NULL) return -1;

    quic->default_tp.initial_max_stream_data_bidi_remote = STREAM_WINDOW;
    quic->default_tp.active_connection_id_limit = SLIPSTREAM_CIDS_PER_PATH;
    quic->default_tp.initial_max_path_id = SLIPSTREAM_MAX_RESOLVER_PATHS - 1;
    picoquic_set_default_handshake_timeout(quic, PICOQUIC_MICROSEC_HANDSHAKE_MAX);
    picoquic_set_cookie_mode(quic, 0);
    picoquic_set_default_priority(quic, 2);
#ifdef BUILD_LOGLIB
    picoquic_set_qlog(quic, config.qlog_dir);
    debug_printf_push_stream(stderr);
#endif
    picoquic_set_key_log_file_from_env(quic);
    picoquic_set_default_congestion_algorithm(quic, slipstream_server_cc_algorithm);
    picoquic_set_default_pmtud_policy(quic, picoquic_pmtud_required);

    picoquic_packet_loop_param_t param = {0};
    if (listen_ipv6) {
        param.local_af = AF_INET6;
    } else {
        param.local_af = AF_INET;
    }
    param.local_port = server_port;
    param.do_not_use_gso = 1;
    param.is_client = 0;
    param.decode = server_decode;
    param.encode = server_encode;

    picoquic_network_thread_ctx_t thread_ctx = {0};
    thread_ctx.quic = quic;
    thread_ctx.param = &param;
    thread_ctx.loop_callback = slipstream_server_sockloop_callback;
    thread_ctx.loop_callback_ctx = &default_context;

#ifdef __linux__
    default_context.epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (default_context.epoll_fd < 0) {
        picoquic_free(quic);
        return -1;
    }
#endif

    signal(SIGTERM, server_sighandler);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
    slipstream_packet_loop_bound(&thread_ctx, listen_ipv4 != NULL ? &local : NULL,
        step_mtu ? adaptive_reply_limit : NULL);
    ret = thread_ctx.return_code;

    picoquic_free(quic);
#ifdef __linux__
    close(default_context.epoll_fd);
#endif
    free(server_domain_name);
    return ret;
}
