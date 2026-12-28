// ReSharper disable CppDFAUnreachableCode
#include <stdint.h>
#include <stdio.h>
#include <picoquic.h>
#include <picoquic_packet_loop.h>
#include <picoquic_utils.h>
#include <picosocks.h>
#ifdef BUILD_LOGLIB
#include <autoqlog.h>
#endif
#include <assert.h>
#include <limits.h>
#include <stdlib.h>
#include <picoquic_internal.h>
#include <pthread.h>
#include <signal.h>
#include <slipstream_sockloop.h>
#include <slipstream_pollset.h>
#include <stdbool.h>
#include <arpa/nameser.h>
#include <sys/ioctl.h>
#include <sys/param.h>
#include <sys/poll.h>
#ifndef _WINDOWS
#include <sys/resource.h>
#endif

#include "lua-resty-base-encoding-base32.h"
#include "picoquic_config.h"
#include "slipstream.h"
#include "slipstream_inline_dots.h"
#include "slipstream_utils.h"
#include "SPCDNS/src/dns.h"
#include "SPCDNS/src/mappings.h"

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#include "slipstream_output.h"
#include "slipstream_schedule.h"
#include "slipstream_tier.h"
#include <netinet/tcp.h>

volatile sig_atomic_t should_shutdown = 0;

void client_sighandler(int signum) {
    DBG_PRINTF("Signal %d received", signum);
    should_shutdown = 1;
}

#define SLIPSTREAM_ACTIVE_POLL_INTERVAL_MIN_US 20000
#define SLIPSTREAM_ACTIVE_POLL_INTERVAL_MAX_US 160000
#define RESOLVER_STAGGER_US 160000
#define RESOLVER_SILENT_TIMEOUT_US 3000000
#define RESOLVER_HANDSHAKE_TIMEOUT_US 10000000
#define RESOLVER_RETRY_INITIAL_US 15000000
#define RESOLVER_RETRY_MAX_US 120000000
#define RESOLVER_HANDSHAKE_RETRY_MAX_US 8000000
#define RESOLVER_STALL_US 6000000
#define SLIPSTREAM_RESOLVER_PATH_ID_UNKNOWN UINT64_MAX
#define SLIPSTREAM_RESOLVER_BAD_LOSS_PERMILLE 200
#define SLIPSTREAM_RESOLVER_SWITCH_SCORE_MARGIN_US 250000
#define SLIPSTREAM_RESOLVER_LOSS_SCORE_US_PER_PERMILLE 4000
#define SLIPSTREAM_RESOLVER_MTU_MIN_BYTES 96
#define SLIPSTREAM_RESOLVER_MTU_SHARP_LOSS_PERMILLE 500
#define SLIPSTREAM_RESOLVER_MTU_RECOVERY_LOSS_PERMILLE 40
#define SLIPSTREAM_RESOLVER_MTU_BACKOFF_INTERVAL_US 2000000
#define SLIPSTREAM_RESOLVER_MTU_GROW_INTERVAL_US 2000000
#define SLIPSTREAM_RESOLVER_MTU_STEP_MIN_BYTES 12
#define SLIPSTREAM_RESOLVER_MTU_GROW_STEP_BYTES 16
#define SLIPSTREAM_RESOLVER_MTU_GOOD_WINDOWS_TO_GROW 3
#define SLIPSTREAM_RESOLVER_MTU_BAD_WINDOWS 3
#define SLIPSTREAM_RESOLVER_SAMPLE_STALE_US 12000000
#define SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS 3

static const char* slipstream_client_event_name(picoquic_call_back_event_t event) {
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

/* Only the event loop owns paths, TCP streams and racing connections. */
typedef struct {
    uint64_t id;
    uint64_t rx_bytes;
    uint64_t last_rx, reserve_until;
    uint64_t rtt;
    uint64_t lost_packets;
    uint64_t lost_bytes;
    uint64_t delivered_bytes;
    uint64_t loss_since;
    uint64_t loss_permille;
    uint64_t cwin;
    uint8_t bad_windows;
    bool verified;
    bool slow;
    slipstream_share_t share;
    uint64_t measured, last_delivered, last_received, up_rate, down_rate;
    uint64_t last_replies;
    unsigned reply_qps, reply_size;
    slipstream_upload_sample_t upload;
    slipstream_poll_sample_t polls;
    uint64_t probe_progress, probe_sequence, last_empty;
} resolver_path_t;

typedef struct {
    resolver_path_t path;
    uint64_t retry_at;
    uint64_t backoff;
    size_t send_mtu;
    uint64_t mtu_adjusted_at;
    uint8_t mtu_good_windows;
    uint8_t mtu_bad_windows;
    bool attempted;
    bool qualified;
    bool proven;
    unsigned warm_rank;
} resolver_t;

typedef struct {
    picoquic_cnx_t* cnx;
    size_t index;
    uint64_t started;
} resolver_attempt_t;

typedef struct st_slipstream_client_stream_ctx_t {
    struct st_slipstream_client_stream_ctx_t* next_stream;
    struct st_slipstream_client_stream_ctx_t* previous_stream;
    int fd;
    uint64_t stream_id;
    volatile sig_atomic_t set_active;
    volatile int poller_active;
    int ref_count;
    slipstream_output_t out;
    uint64_t retry_write, sent, last_send;
    uint8_t priority;
    bool bulk;
} slipstream_client_stream_ctx_t;

typedef struct st_slipstream_client_ctx_t {
    picoquic_cnx_t* cnx;
    slipstream_client_stream_ctx_t* first_stream;
    picoquic_network_thread_ctx_t* thread_ctx;
    slipstream_pollset_t* pollset;
    struct st_address_t* server_addresses;
    size_t server_address_count;
    bool ready;
    bool reconnect_pending;
    bool packed_queries_enabled;
    uint8_t control_match_pos;
    int listen_sock;
    size_t keep_alive_interval;
    resolver_t* resolvers;
    resolver_attempt_t attempts[SLIPSTREAM_MAX_RESOLVER_PATHS];
    size_t active_resolver_index;
    size_t cursor;
    size_t verified_count;
    uint64_t next_launch;
    uint64_t next_health, next_liveness;
    uint64_t next_probe;
    uint64_t next_selection;
    uint64_t last_progress;
    uint64_t demand_since;
    uint64_t last_status;
    uint64_t last_activity;
    uint64_t burst_until;
    uint64_t traffic_window;
    uint64_t traffic_bytes;
    uint64_t upload_sample_at, upload_tx, poll_recover_until;
    uint64_t bulk_until, last_measure, measure_tx, measure_rx;
    uint64_t measure_queries, measure_replies;
    slipstream_tier_t up_tier, down_tier;
    slipstream_short_t pending_short;
    unsigned tuning, slow_direction;
    unsigned direction, power_hint, pending_hint, network_changed;
    bool control;
    uint64_t tx_bytes;
    uint64_t report_tx;
    uint64_t report_rx;
    uint64_t report_queries, report_responses, report_empty, report_repeats;
    size_t path_budget;
    size_t available_count;
    size_t last_good;
    pthread_mutex_t pending_lock;
    int pending[64];
    size_t pending_count;
    uint32_t active_poll_interval_us;
    uint32_t active_poll_interval_min_us;
    uint32_t active_poll_interval_max_us;
    uint64_t resolver_health_interval_us;
    uint64_t resolver_reselection_interval_us;
    slipstream_power_profile_t power_profile;
    bool metrics_enabled;
    bool energy_saving_multipath;
    bool energy_policy_sent;
    uint64_t metrics_started_at;
    uint64_t metrics_loop_wakeups;
    uint64_t metrics_poll_requests;
    uint64_t metrics_dns_queries;
    uint64_t metrics_dns_query_bytes;
    uint64_t metrics_dns_responses;
    uint64_t metrics_dns_response_bytes;
    uint64_t metrics_empty_responses;
    uint64_t metrics_stream_data_bytes;
} slipstream_client_ctx_t;

char* client_domain_name = NULL;
size_t client_domain_name_len = 0;
static size_t client_legacy_query_payload_budget = 0;
static size_t client_packed_query_payload_budget = 0;
static size_t client_query_payload_budget = 0;
static size_t client_query_label_max = SLIPSTREAM_DNS_LEGACY_ENCODED_LABEL_MAX;
static bool client_packed_queries_allowed = false;
static const uint32_t client_response_mtu_max = SLIPSTREAM_CLIENT_RESPONSE_MTU_MAX;

static const char* slipstream_power_profile_name(slipstream_power_profile_t profile) {
    switch (profile) {
    case SLIPSTREAM_POWER_ADAPTIVE:
        return "adaptive";
    case SLIPSTREAM_POWER_LOW_LATENCY:
        return "low-latency";
    case SLIPSTREAM_POWER_BATTERY_SAVING:
        return "battery-saving";
    case SLIPSTREAM_POWER_BALANCED:
    default:
        return "balanced";
    }
}

static void slipstream_client_apply_power_profile(slipstream_client_ctx_t* client_ctx,
                                                  slipstream_power_profile_t profile) {
    client_ctx->power_profile = profile;
    client_ctx->energy_saving_multipath = profile == SLIPSTREAM_POWER_BATTERY_SAVING;
    switch (profile) {
    case SLIPSTREAM_POWER_LOW_LATENCY:
        client_ctx->active_poll_interval_min_us = SLIPSTREAM_ACTIVE_POLL_INTERVAL_MIN_US;
        client_ctx->active_poll_interval_max_us = SLIPSTREAM_ACTIVE_POLL_INTERVAL_MAX_US;
        client_ctx->resolver_health_interval_us = 1000000;
        client_ctx->resolver_reselection_interval_us = 30000000;
        break;
    case SLIPSTREAM_POWER_BATTERY_SAVING:
        client_ctx->active_poll_interval_min_us = 250000;
        client_ctx->active_poll_interval_max_us = 5000000;
        client_ctx->resolver_health_interval_us = 10000000;
        client_ctx->resolver_reselection_interval_us = 120000000;
        break;
    case SLIPSTREAM_POWER_ADAPTIVE:
        client_ctx->active_poll_interval_min_us = 50000;
        client_ctx->active_poll_interval_max_us = 2000000;
        client_ctx->resolver_health_interval_us = 1000000;
        client_ctx->resolver_reselection_interval_us = 15000000;
        break;
    case SLIPSTREAM_POWER_BALANCED:
    default:
        client_ctx->active_poll_interval_min_us = 50000;
        client_ctx->active_poll_interval_max_us = 1000000;
        client_ctx->resolver_health_interval_us = 3000000;
        client_ctx->resolver_reselection_interval_us = 60000000;
        break;
    }
    client_ctx->active_poll_interval_us = client_ctx->active_poll_interval_min_us;
}

static void slipstream_client_report_metrics(const slipstream_client_ctx_t* client_ctx) {
    if (client_ctx == NULL || !client_ctx->metrics_enabled) {
        return;
    }

    uint64_t user_us = 0;
    uint64_t system_us = 0;
#ifndef _WINDOWS
    struct rusage usage = {0};
    (void)getrusage(RUSAGE_SELF, &usage);
    user_us = (uint64_t)usage.ru_utime.tv_sec * 1000000ULL + (uint64_t)usage.ru_utime.tv_usec;
    system_us = (uint64_t)usage.ru_stime.tv_sec * 1000000ULL + (uint64_t)usage.ru_stime.tv_usec;
#endif
    const uint64_t elapsed_us = picoquic_current_time() - client_ctx->metrics_started_at;
    fprintf(stderr,
            "Client energy metrics: profile=%s elapsed_ms=%llu cpu_user_ms=%llu cpu_system_ms=%llu "
            "loop_wakeups=%llu poll_requests=%llu dns_queries=%llu dns_query_bytes=%llu "
            "dns_responses=%llu dns_response_bytes=%llu empty_responses=%llu stream_data_bytes=%llu\n",
            slipstream_power_profile_name(client_ctx->power_profile),
            (unsigned long long)(elapsed_us / 1000),
            (unsigned long long)(user_us / 1000),
            (unsigned long long)(system_us / 1000),
            (unsigned long long)client_ctx->metrics_loop_wakeups,
            (unsigned long long)client_ctx->metrics_poll_requests,
            (unsigned long long)client_ctx->metrics_dns_queries,
            (unsigned long long)client_ctx->metrics_dns_query_bytes,
            (unsigned long long)client_ctx->metrics_dns_responses,
            (unsigned long long)client_ctx->metrics_dns_response_bytes,
            (unsigned long long)client_ctx->metrics_empty_responses,
            (unsigned long long)client_ctx->metrics_stream_data_bytes);
}

#define SLIPSTREAM_DNS_NAME_BUFSIZE 255

static size_t slipstream_base32_encoded_len(size_t raw_len) {
    return (raw_len * 8 + 4) / 5;
}

static size_t slipstream_dotified_encoded_len(size_t encoded_len, size_t label_max) {
    if (encoded_len == 0) {
        return 0;
    }
    return encoded_len + (encoded_len - 1) / label_max;
}

static size_t slipstream_client_legacy_query_budget(size_t domain_len) {
    if (domain_len >= 240) {
        return 0;
    }
    return ((240 - domain_len) * 5) / 8;
}

static size_t slipstream_client_packed_query_budget(size_t domain_len) {
    const size_t suffix_len = domain_len + 2; /* dot before domain plus final root dot */
    if (suffix_len >= SLIPSTREAM_DNS_NAME_BUFSIZE) {
        return 0;
    }

    const size_t max_dotified_len = (SLIPSTREAM_DNS_NAME_BUFSIZE - 1) - suffix_len;
    size_t payload = (max_dotified_len * 5) / 8;
    while (payload > 0) {
        const size_t encoded_len = slipstream_base32_encoded_len(payload);
        if (slipstream_dotified_encoded_len(encoded_len, SLIPSTREAM_DNS_ENCODED_LABEL_MAX) <= max_dotified_len) {
            return payload;
        }
        payload--;
    }

    return 0;
}

static int slipstream_connect(struct sockaddr_storage* server_address,
                              picoquic_quic_t* quic, picoquic_cnx_t** cnx,
                              slipstream_client_ctx_t* client_ctx);
static void slipstream_client_apply_resolver_mtu(slipstream_client_ctx_t* client_ctx,
                                                 size_t resolver_index,
                                                 uint64_t unique_path_id,
                                                 const char* reason);
static size_t slipstream_client_clamp_adaptive_mtu(size_t mtu);
static size_t slipstream_client_find_resolver_by_path_id(slipstream_client_ctx_t* client_ctx,
                                                         picoquic_cnx_t* cnx,
                                                         uint64_t unique_path_id);

static void slipstream_client_advertise_response_mtu(picoquic_quic_t* quic) {
    picoquic_tp_t tp = *picoquic_get_default_tp(quic);
    tp.max_packet_size = client_response_mtu_max;
    tp.active_connection_id_limit = SLIPSTREAM_CIDS_PER_PATH;
    tp.initial_max_path_id = SLIPSTREAM_MAX_RESOLVER_PATHS - 1;
    (void)picoquic_set_default_tp(quic, &tp);
}

static void slipstream_client_set_query_mtu(picoquic_quic_t* quic, size_t query_mtu) {
    picoquic_set_mtu_max(quic, (uint32_t)query_mtu);
    picoquic_set_initial_send_mtu(quic, (uint32_t)query_mtu, (uint32_t)query_mtu);
    slipstream_client_advertise_response_mtu(quic);
    quic->default_tp.initial_max_stream_data_bidi_local = STREAM_WINDOW;
}

static void slipstream_client_use_legacy_queries(slipstream_client_ctx_t* client_ctx) {
    client_ctx->packed_queries_enabled = false;
    client_ctx->control_match_pos = 0;
    client_query_payload_budget = client_legacy_query_payload_budget;
    client_query_label_max = SLIPSTREAM_DNS_LEGACY_ENCODED_LABEL_MAX;
}

static void slipstream_client_enable_packed_queries(picoquic_cnx_t* cnx, slipstream_client_ctx_t* client_ctx) {
    if (!client_packed_queries_allowed) {
        fprintf(stderr, "Client packed DNS queries offered by server but disabled\n");
        return;
    }
    if (client_ctx->packed_queries_enabled || client_packed_query_payload_budget <= client_legacy_query_payload_budget) {
        return;
    }

    size_t old_query_payload_budget = client_query_payload_budget;
    client_ctx->packed_queries_enabled = true;
    client_query_payload_budget = client_packed_query_payload_budget;
    client_query_label_max = SLIPSTREAM_DNS_ENCODED_LABEL_MAX;

    picoquic_quic_t* quic = picoquic_get_quic_ctx(cnx);
    slipstream_client_set_query_mtu(quic, client_packed_query_payload_budget);

    if (client_ctx->resolvers != NULL) {
        for (size_t i = 0; i < client_ctx->server_address_count; i++) {
            if (client_ctx->resolvers[i].send_mtu == 0 ||
                client_ctx->resolvers[i].send_mtu >= old_query_payload_budget) {
                client_ctx->resolvers[i].send_mtu = client_query_payload_budget;
            } else {
                client_ctx->resolvers[i].send_mtu =
                    slipstream_client_clamp_adaptive_mtu(client_ctx->resolvers[i].send_mtu);
            }
        }
    }

    for (int i = 0; i < cnx->nb_paths; i++) {
        if (cnx->path[i] != NULL) {
            size_t resolver_index = slipstream_client_find_resolver_by_path_id(client_ctx, cnx,
                                                                               cnx->path[i]->unique_path_id);
            if (resolver_index != SIZE_MAX) {
                slipstream_client_apply_resolver_mtu(client_ctx, resolver_index,
                                                     cnx->path[i]->unique_path_id, "applied");
            } else if (cnx->path[i]->send_mtu < client_packed_query_payload_budget) {
                cnx->path[i]->send_mtu = client_packed_query_payload_budget;
                cnx->path[i]->send_mtu_max_tried = client_packed_query_payload_budget;
                cnx->path[i]->mtu_probe_sent = 0;
            }
        }
    }

    fprintf(stderr, "Client packed DNS queries enabled: payload=%zu label=%zu\n",
            client_query_payload_budget, client_query_label_max);
}

static void slipstream_client_process_control_stream(picoquic_cnx_t* cnx,
                                                     slipstream_client_ctx_t* client_ctx,
                                                     const uint8_t* bytes,
                                                     size_t length) {
    const char* magic = SLIPSTREAM_QUERY_PACK_CONTROL;
    const size_t magic_len = sizeof(SLIPSTREAM_QUERY_PACK_CONTROL) - 1;

    for (size_t i = 0; i < length; i++) {
        if (bytes[i] == (uint8_t)magic[client_ctx->control_match_pos]) {
            client_ctx->control_match_pos++;
            if (client_ctx->control_match_pos == magic_len) {
                client_ctx->control_match_pos = 0;
                slipstream_client_enable_packed_queries(cnx, client_ctx);
                return;
            }
        } else {
            client_ctx->control_match_pos = bytes[i] == (uint8_t)magic[0] ? 1 : 0;
        }
    }
}

static void slipstream_client_send_energy_policy(picoquic_cnx_t* cnx,
                                                 slipstream_client_ctx_t* client_ctx) {
    if (client_ctx->energy_policy_sent) {
        return;
    }
    uint8_t policy[sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1 + 1 + 4] = {0};
    memcpy(policy, SLIPSTREAM_ENERGY_POLICY_CONTROL, sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1);
    policy[sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1] = (uint8_t)client_ctx->power_profile;
    const uint32_t idle_budget_ms = client_ctx->active_poll_interval_max_us / 1000;
    const size_t offset = sizeof(SLIPSTREAM_ENERGY_POLICY_CONTROL) - 1 + 1;
    policy[offset] = (uint8_t)(idle_budget_ms & 0xff);
    policy[offset + 1] = (uint8_t)((idle_budget_ms >> 8) & 0xff);
    policy[offset + 2] = (uint8_t)((idle_budget_ms >> 16) & 0xff);
    policy[offset + 3] = (uint8_t)((idle_budget_ms >> 24) & 0xff);

    const uint64_t stream_id = picoquic_get_next_local_stream_id(cnx, 1);
    if (picoquic_add_to_stream(cnx, stream_id, policy, sizeof(policy), 1) == 0) {
        client_ctx->energy_policy_sent = true;
        fprintf(stderr, "Client energy policy negotiated: profile=%s idle-budget-ms=%u\n",
                slipstream_power_profile_name(client_ctx->power_profile), idle_budget_ms);
    }
}

/* Only actual payload contributes to the bulk tier. */
static void record_traffic(slipstream_client_ctx_t* ctx, size_t length, bool upload) {
    if (upload) ctx->tx_bytes += length;
    if (ctx->power_profile != SLIPSTREAM_POWER_ADAPTIVE) return;
    uint64_t now = picoquic_current_time();
    if (now >= ctx->traffic_window) {
        ctx->traffic_window = now + 1000000;
        ctx->traffic_bytes = 0;
    }
    ctx->traffic_bytes += length;
    if (ctx->traffic_bytes >= 8192) ctx->bulk_until = now + 8000000;
    ctx->last_activity = now;
    if (upload) ctx->burst_until = now + 250000;
}

static void slipstream_client_note_poll_activity(slipstream_client_ctx_t* client_ctx) {
    if (client_ctx != NULL) {
        client_ctx->active_poll_interval_us = client_ctx->active_poll_interval_min_us;
        if (client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE) {
            client_ctx->last_activity = picoquic_current_time();
            /* Bound fast polling to a short activity window. */
            client_ctx->burst_until = client_ctx->last_activity + 200000;
        }
        if (client_ctx->cnx != NULL) {
            picoquic_set_app_wake_time(client_ctx->cnx,
                picoquic_current_time() + client_ctx->active_poll_interval_min_us);
        }
    }
}

static void slipstream_client_note_empty_poll(slipstream_client_ctx_t* client_ctx) {
    if (client_ctx == NULL || !client_ctx->ready || client_ctx->cnx == NULL ||
        client_ctx->first_stream == NULL) {
        return;
    }

    uint64_t now = picoquic_current_time();
    uint32_t interval = client_ctx->active_poll_interval_us;
    if (interval < client_ctx->active_poll_interval_min_us) {
        interval = client_ctx->active_poll_interval_min_us;
    }
    if (client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE && now < client_ctx->burst_until) {
        /* An empty reply to a previous batch must not put a freshly sent
         * request to sleep. A burst is extended only by actual activity. */
        interval = client_ctx->active_poll_interval_min_us;
    } else if (interval < client_ctx->active_poll_interval_max_us) {
        /* Only accelerate idle backoff after real payload has stopped.
         * A local write or received stream byte immediately resets it. */
        bool quiet = client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE &&
            client_ctx->power_hint == 'L' && now > client_ctx->last_activity + 1000000;
        interval *= quiet ? 4 : 2;
        if (interval > client_ctx->active_poll_interval_max_us) {
            interval = client_ctx->active_poll_interval_max_us;
        }
    }
    client_ctx->active_poll_interval_us = interval;
    picoquic_set_app_wake_time(client_ctx->cnx, now + interval);
}

ssize_t client_encode_segment(dns_packet_t* packet, size_t* packet_len, const unsigned char* src_buf, size_t src_buf_len) {
    char name[SLIPSTREAM_DNS_NAME_BUFSIZE];
    if (src_buf_len > client_query_payload_budget) {
        DBG_PRINTF("query payload too large: %zu > %zu", src_buf_len, client_query_payload_budget);
        return -1;
    }

    const size_t len = b32_encode(&name[0], (const char*) src_buf, src_buf_len, true, false);
    const size_t encoded_len = slipstream_inline_dotify_label_max(name, sizeof(name), len, client_query_label_max);
    if (encoded_len == (size_t)-1) {
        DBG_PRINTF("could not dotify query payload: encoded_len=%zu", len);
        return -1;
    }
    name[encoded_len] = '.';

    memcpy(&name[encoded_len + 1], client_domain_name, client_domain_name_len);
    name[encoded_len + 1 + client_domain_name_len] = '.';
    name[encoded_len + 1 + client_domain_name_len + 1] = '\0';

    dns_question_t question;
    question.name = name;
    question.type = RR_TXT;
    question.class = CLASS_IN;

    dns_answer_t edns = {0};
    edns.opt.name = ".";
    edns.opt.type = RR_OPT;
    edns.opt.class = CLASS_UNKNOWN;
    edns.opt.ttl = 0;
    edns.opt.udp_payload = 1232;

    dns_query_t query = {0};
    query.id = rand() % UINT16_MAX;
    query.query = true;
    query.opcode = OP_QUERY;
    query.rd = true;
    query.rcode = RCODE_OKAY;
    query.qdcount = 1;
    query.questions = &question;
    query.arcount = 1;
    query.additional = &edns;

    const dns_rcode_t rc = dns_encode(packet, packet_len, &query);
    if (rc != RCODE_OKAY) {
        DBG_PRINTF( "dns_encode() = (%d) %s: %s\n", rc, dns_rcode_text(rc), name);
        return -1;
    }

    return 0;
}

ssize_t client_encode(void* slot_p, void* callback_ctx, unsigned char** dest_buf, const unsigned char* src_buf, size_t src_buf_len, size_t* segment_len, struct sockaddr_storage* peer_addr, struct sockaddr_storage* local_addr) {
    slipstream_client_ctx_t* client_ctx = (slipstream_client_ctx_t*)callback_ctx;
    // optimize path for single segment
    if (src_buf_len <= *segment_len) {
#ifdef NOENCODE
        if (src_buf_len > PICOQUIC_MAX_PACKET_SIZE) {
            return -1;
        }
        memcpy(*dest_buf, src_buf, src_buf_len);

        return src_buf_len;
#endif
        size_t packet_len = MAX_DNS_QUERY_SIZE;
        unsigned char* packet = *dest_buf;
        const ssize_t ret = client_encode_segment((dns_packet_t*) packet, &packet_len, src_buf, src_buf_len);
        if (ret < 0) {
            return -1;
        }

        *dest_buf = packet;
        *segment_len = packet_len;

        if (client_ctx != NULL) {
            client_ctx->metrics_dns_queries++;
            client_ctx->metrics_dns_query_bytes += packet_len;
        }

        return packet_len;
    }

#ifdef NOENCODE
    assert(false);
#endif

    size_t num_segments = (src_buf_len + *segment_len - 1) / *segment_len;
    unsigned char* packets = malloc(MAX_DNS_QUERY_SIZE * num_segments);
    if (packets == NULL) {
        return -1;
    }
    unsigned char* current_packet = packets;

    const unsigned char* segment = src_buf;
    size_t first_packet_len = 0;
    for (size_t i = 0; i < num_segments; i++) {
        size_t current_segment_len = MIN(*segment_len, src_buf_len - (size_t)(segment - src_buf));
        size_t packet_len = MAX_DNS_QUERY_SIZE;
        const ssize_t ret = client_encode_segment((dns_packet_t*) current_packet, &packet_len, segment, current_segment_len);
        if (ret < 0) {
            free(packets);
            return -1;
        }

        if (first_packet_len == 0) {
            first_packet_len = packet_len;
        } else {
            if (packet_len > first_packet_len) {
                DBG_PRINTF("current encoded segment length %d > %d than first segment\n", packet_len, first_packet_len);
                free(packets);
                return -1;
            }
        }

        current_packet += packet_len;
        segment += current_segment_len;
        if (client_ctx != NULL) {
            client_ctx->metrics_dns_queries++;
            client_ctx->metrics_dns_query_bytes += packet_len;
        }
    }

    *dest_buf = packets;
    *segment_len = first_packet_len;

    return current_packet - packets;
}

ssize_t client_decode(void* slot_p, void* callback_ctx, unsigned char** dest_buf, const unsigned char* src_buf, size_t src_buf_len, struct sockaddr_storage* peer_addr, struct sockaddr_storage* local_addr) {
#ifdef NODECODE
    if (src_buf_len > PICOQUIC_MAX_PACKET_SIZE) {
        return 0;
    }
    memcpy(*dest_buf, src_buf, src_buf_len);

    return src_buf_len;
#endif

    size_t bufsize = DNS_DECODEBUF_4K * sizeof(dns_decoded_t);
    dns_decoded_t decoded[DNS_DECODEBUF_4K];
    const dns_rcode_t rc = dns_decode(decoded, &bufsize, (const dns_packet_t*) src_buf, src_buf_len);
    if (rc != RCODE_OKAY) {
        DBG_PRINTF("dns_decode() = (%d) %s", rc, dns_rcode_text(rc));
        return 0;
    }

    const dns_query_t *query = (dns_query_t *)decoded;

    if (query->query == 1) {
        DBG_PRINTF("[%d] dns record is not a response", query->id, NULL);
        return 0;
    }

    if (query->rcode == RCODE_NAME_ERROR) {
        // returned when the server has nothing to send
        slipstream_client_ctx_t* client_ctx = (slipstream_client_ctx_t*)callback_ctx;
        if (client_ctx != NULL) {
            client_ctx->metrics_dns_responses++;
            client_ctx->metrics_empty_responses++;
            client_ctx->metrics_dns_response_bytes += src_buf_len;
        }
        /* Empty DNS replies are not authenticated QUIC progress. They can
         * delay an aggressive recheck, never qualify a path or reset the
         * session watchdog. Only consider current, validated endpoints. */
        if (client_ctx && client_ctx->ready && client_ctx->cnx && peer_addr &&
            client_ctx->cnx->is_multipath_enabled &&
            query->qdcount == 1 && query->questions[0].type == RR_TXT) {
            picoquic_cnx_t* cnx = client_ctx->cnx;
            for (int pi = 0; pi < cnx->nb_paths; ++pi) {
                picoquic_path_t* path = cnx->path[pi];
                if (!path->challenge_verified || path->path_is_demoted ||
                    picoquic_compare_addr((struct sockaddr*)&path->peer_addr, (struct sockaddr*)peer_addr)) continue;
                size_t i = slipstream_client_find_resolver_by_path_id(client_ctx, cnx, path->unique_path_id);
                if (i != SIZE_MAX && client_ctx->resolvers[i].path.id == path->unique_path_id)
                    client_ctx->resolvers[i].path.last_empty = picoquic_current_time();
                break;
            }
        }
        slipstream_client_note_empty_poll((slipstream_client_ctx_t*)callback_ctx);
        return 0;
    }

    if (query->rcode != RCODE_OKAY) {
        DBG_PRINTF("[%d] dns record rcode not okay: %d", query->id, query->rcode);
        return 0;
    }

    if (query->ancount != 1) {
        // DBG_PRINTF("[%d] dns record should contain exactly one answer", query->id);
        return 0;
    }

    dns_txt_t *answer_txt = (dns_txt_t*) &query->answers[0];
    if (answer_txt->type != RR_TXT) {
        DBG_PRINTF("[%d] answer type is not TXT", query->id, NULL);
        return 0;
    }

    if (answer_txt->len > PICOQUIC_MAX_PACKET_SIZE) {
        return 0;
    }
    slipstream_client_ctx_t* client_ctx = (slipstream_client_ctx_t*)callback_ctx;
    if (client_ctx != NULL) {
        client_ctx->metrics_dns_responses++;
        client_ctx->metrics_dns_response_bytes += src_buf_len;
    }
    memcpy(*dest_buf, answer_txt->text, answer_txt->len);

    return answer_txt->len;
}

slipstream_client_stream_ctx_t* slipstream_client_create_stream_ctx(slipstream_client_ctx_t* client_ctx,
                                                                    int sock_fd) {
    slipstream_client_stream_ctx_t* stream_ctx = malloc(sizeof(slipstream_client_stream_ctx_t));

    if (stream_ctx == NULL) {
        fprintf(stderr, "Memory Error, cannot create stream for sock %d\n", sock_fd);
        return NULL;
    }

    memset(stream_ctx, 0, sizeof(slipstream_client_stream_ctx_t));
    if (client_ctx->first_stream == NULL) {
        client_ctx->first_stream = stream_ctx;
    } else {
        stream_ctx->next_stream = client_ctx->first_stream;
        stream_ctx->next_stream->previous_stream = stream_ctx;
        client_ctx->first_stream = stream_ctx;
    }
    stream_ctx->fd = sock_fd;
    stream_ctx->stream_id = -1;
    stream_ctx->ref_count = 1;

    return stream_ctx;
}

static void slipstream_client_stream_retain(slipstream_client_stream_ctx_t* stream_ctx) {
    __sync_add_and_fetch(&stream_ctx->ref_count, 1);
}

static void slipstream_client_stream_release(slipstream_client_stream_ctx_t* stream_ctx);

static void slipstream_client_pollset_retain(void* item) {
    slipstream_client_stream_retain((slipstream_client_stream_ctx_t*)item);
}

static void slipstream_client_pollset_release(void* item) {
    slipstream_client_stream_release((slipstream_client_stream_ctx_t*)item);
}

static void slipstream_client_pollset_ready(void* callback_ctx, void* item) {
    slipstream_client_ctx_t* client_ctx = callback_ctx;
    slipstream_client_stream_ctx_t* stream_ctx = item;
    if (stream_ctx->fd != -1) {
        stream_ctx->set_active = 1;
    }
    __sync_lock_release(&stream_ctx->poller_active);
    if (client_ctx->thread_ctx != NULL) {
        (void)picoquic_wake_up_network_thread(client_ctx->thread_ctx);
    }
}

static void slipstream_client_stream_release(slipstream_client_stream_ctx_t* stream_ctx) {
    if (__sync_sub_and_fetch(&stream_ctx->ref_count, 1) == 0) {
        if (stream_ctx->fd != -1) {
            close(stream_ctx->fd);
            stream_ctx->fd = -1;
        }
        free(stream_ctx);
    }
}

static void slipstream_client_free_stream_ctx(slipstream_client_ctx_t* client_ctx, slipstream_client_stream_ctx_t* stream_ctx) {
    if (stream_ctx->previous_stream != NULL) {
        stream_ctx->previous_stream->next_stream = stream_ctx->next_stream;
    }
    if (stream_ctx->next_stream != NULL) {
        stream_ctx->next_stream->previous_stream = stream_ctx->previous_stream;
    }
    if (client_ctx->first_stream == stream_ctx) {
        client_ctx->first_stream = stream_ctx->next_stream;
    }

    if (client_ctx->cnx != NULL && stream_ctx->stream_id != UINT64_MAX) {
        picoquic_unlink_app_stream_ctx(client_ctx->cnx, stream_ctx->stream_id);
        stream_ctx->stream_id = UINT64_MAX;
    }

    if (client_ctx->pollset != NULL) {
        slipstream_pollset_remove(client_ctx->pollset, stream_ctx);
    }
    if (stream_ctx->fd != -1) {
        close(stream_ctx->fd);
        stream_ctx->fd = -1;
    }

    free_queue(&stream_ctx->out);
    slipstream_client_stream_release(stream_ctx);
}

static void slipstream_client_schedule_active_poll(slipstream_client_ctx_t* client_ctx, uint64_t current_time) {
    if (!client_ctx->ready || client_ctx->cnx == NULL || client_ctx->first_stream == NULL) {
        if (client_ctx->cnx != NULL) {
            picoquic_set_app_wake_time(client_ctx->cnx, 0);
        }
        return;
    }

    uint32_t interval = client_ctx->active_poll_interval_us;
    if (interval < client_ctx->active_poll_interval_min_us) {
        interval = client_ctx->active_poll_interval_min_us;
        client_ctx->active_poll_interval_us = interval;
    }
    if (current_time < client_ctx->burst_until && interval == client_ctx->active_poll_interval_min_us)
        interval = client_ctx->power_hint == 'L' ? 35000 : 12000;
    const uint64_t next_poll = current_time + interval;
    if (client_ctx->cnx->app_wake_time == 0 || client_ctx->cnx->app_wake_time > next_poll) {
        picoquic_set_app_wake_time(client_ctx->cnx, next_poll);
    }
}

static size_t slipstream_client_find_resolver_by_path_id(slipstream_client_ctx_t* client_ctx,
                                                         picoquic_cnx_t* cnx,
                                                         uint64_t unique_path_id) {
    if (cnx != NULL) {
        struct sockaddr_storage peer_addr = {0};
        if (picoquic_get_path_addr(cnx, unique_path_id, 2, &peer_addr) == 0) {
            for (size_t i = 0; i < client_ctx->server_address_count; i++) {
                if (picoquic_compare_addr((const struct sockaddr*)&client_ctx->server_addresses[i].server_address,
                                          (const struct sockaddr*)&peer_addr) == 0) {
                    return i;
                }
            }
        }
    }

    return SIZE_MAX;
}

static size_t slipstream_client_adaptive_mtu_floor(void) {
    size_t floor = SLIPSTREAM_RESOLVER_MTU_MIN_BYTES;
    if (client_query_payload_budget < floor) {
        floor = client_query_payload_budget;
    }
    if (floor < PICOQUIC_MIN_SEGMENT_SIZE && client_query_payload_budget >= PICOQUIC_MIN_SEGMENT_SIZE) {
        floor = PICOQUIC_MIN_SEGMENT_SIZE;
    }
    return floor;
}

static size_t slipstream_client_clamp_adaptive_mtu(size_t mtu) {
    size_t floor = slipstream_client_adaptive_mtu_floor();
    if (mtu < floor) {
        mtu = floor;
    }
    if (mtu > client_query_payload_budget) {
        mtu = client_query_payload_budget;
    }
    return mtu;
}

static size_t slipstream_client_connect_mtu_floor(void) {
    size_t floor = slipstream_client_adaptive_mtu_floor();
    if (floor < PICOQUIC_ENFORCED_INITIAL_MTU &&
        client_query_payload_budget >= PICOQUIC_ENFORCED_INITIAL_MTU) {
        floor = PICOQUIC_ENFORCED_INITIAL_MTU;
    }
    return floor;
}

static size_t slipstream_client_clamp_connect_mtu(size_t mtu) {
    size_t floor = slipstream_client_connect_mtu_floor();
    if (mtu < floor) {
        mtu = floor;
    }
    if (mtu > client_query_payload_budget) {
        mtu = client_query_payload_budget;
    }
    return mtu;
}

static void slipstream_client_set_path_mtu(picoquic_path_t* path, size_t target_mtu) {
    path->send_mtu = target_mtu;
    path->send_mtu_max_tried = target_mtu;
    path->mtu_probe_sent = 0;
}

static void slipstream_client_apply_resolver_mtu(slipstream_client_ctx_t* client_ctx,
                                                 size_t resolver_index,
                                                 uint64_t unique_path_id,
                                                 const char* reason) {
    if (client_ctx->cnx == NULL || client_ctx->resolvers == NULL ||
        resolver_index >= client_ctx->server_address_count ||
        unique_path_id == SLIPSTREAM_RESOLVER_PATH_ID_UNKNOWN) {
        return;
    }

    int path_index = picoquic_get_path_id_from_unique(client_ctx->cnx, unique_path_id);
    if (path_index < 0 || path_index >= client_ctx->cnx->nb_paths ||
        client_ctx->cnx->path[path_index] == NULL) {
        return;
    }

    picoquic_path_t* path = client_ctx->cnx->path[path_index];
    size_t target_mtu = slipstream_client_clamp_adaptive_mtu(client_ctx->resolvers[resolver_index].send_mtu);
    resolver_path_t* sample = &client_ctx->resolvers[resolver_index].path;
    sample->share.query_limit = (unsigned)target_mtu;
    path->app_path_ctx = &sample->share;
    if (target_mtu == 0 || path->send_mtu == target_mtu) {
        return;
    }

    size_t old_mtu = path->send_mtu;
    slipstream_client_set_path_mtu(path, target_mtu);
    uint64_t loss_permille = client_ctx->resolvers[resolver_index].path.loss_permille;
    uint64_t cwin = client_ctx->resolvers[resolver_index].path.cwin;
    fprintf(stderr,
            "Client resolver MTU %s: index=%zu/%zu path=%llu old=%zu new=%zu loss=%.1f%% cwin=%llu\n",
            reason,
            resolver_index + 1, client_ctx->server_address_count,
            (unsigned long long)unique_path_id,
            old_mtu, target_mtu,
            (double)loss_permille / 10.0,
            (unsigned long long)cwin);
}

static void slipstream_client_note_resolver_connect_timeout(slipstream_client_ctx_t* client_ctx,
                                                            size_t resolver_index,
                                                            uint64_t current_time) {
    if (client_ctx->resolvers == NULL ||
        resolver_index >= client_ctx->server_address_count) {
        return;
    }

    size_t current_mtu = client_ctx->resolvers[resolver_index].send_mtu;
    if (current_mtu == 0) {
        current_mtu = client_query_payload_budget;
    }
    current_mtu = slipstream_client_clamp_connect_mtu(current_mtu);

    size_t floor = slipstream_client_connect_mtu_floor();
    if (current_mtu <= floor) {
        return;
    }

    size_t step = current_mtu / 4;
    if (step < SLIPSTREAM_RESOLVER_MTU_STEP_MIN_BYTES) {
        step = SLIPSTREAM_RESOLVER_MTU_STEP_MIN_BYTES;
    }
    size_t next_mtu = current_mtu > step ? current_mtu - step : floor;
    if (next_mtu < floor) {
        next_mtu = floor;
    }

    client_ctx->resolvers[resolver_index].send_mtu = next_mtu;
    if (client_ctx->resolvers != NULL) {
        client_ctx->resolvers[resolver_index].mtu_adjusted_at = current_time;
    }

    fprintf(stderr,
            "Client resolver connect MTU reduced after timeout: index=%zu/%zu old=%zu new=%zu\n",
            resolver_index + 1, client_ctx->server_address_count,
            current_mtu, next_mtu);
}

static void slipstream_client_maybe_adapt_resolver_mtu(slipstream_client_ctx_t* client_ctx,
                                                       size_t resolver_index,
                                                       uint64_t unique_path_id,
                                                       uint64_t current_time,
                                                       bool blocked) {
    resolver_t* resolver = &client_ctx->resolvers[resolver_index];
    size_t current_mtu = resolver->send_mtu;
    if (current_mtu == 0) current_mtu = client_query_payload_budget;
    current_mtu = slipstream_client_clamp_adaptive_mtu(current_mtu);
    resolver->send_mtu = current_mtu;

    uint64_t loss_permille = resolver->path.loss_permille;
    /* A single loss burst or congestion-window collapse is not enough. */
    if (loss_permille >= SLIPSTREAM_RESOLVER_MTU_SHARP_LOSS_PERMILLE) {
        if (resolver->mtu_bad_windows < UINT8_MAX) resolver->mtu_bad_windows++;
        resolver->mtu_good_windows = 0;
        if (resolver->mtu_bad_windows < SLIPSTREAM_RESOLVER_MTU_BAD_WINDOWS) return;
        if (resolver->mtu_adjusted_at != 0 &&
            current_time - resolver->mtu_adjusted_at < SLIPSTREAM_RESOLVER_MTU_BACKOFF_INTERVAL_US) {
            return;
        }
        size_t floor = slipstream_client_adaptive_mtu_floor();
        if (current_mtu > floor) {
            /* When only PTO probes remain, try a useful fallback before
             * the stall deadline. Keep gradual changes on delivering paths. */
            size_t step = current_mtu / (blocked ? 4 : 8);
            if (step < SLIPSTREAM_RESOLVER_MTU_STEP_MIN_BYTES) {
                step = SLIPSTREAM_RESOLVER_MTU_STEP_MIN_BYTES;
            }
            size_t next_mtu = current_mtu > step ? current_mtu - step : floor;
            if (next_mtu < floor) next_mtu = floor;
            resolver->send_mtu = next_mtu;
            resolver->mtu_adjusted_at = current_time;
            resolver->mtu_bad_windows = 0;
            resolver->mtu_good_windows = 0;
            slipstream_client_apply_resolver_mtu(client_ctx, resolver_index, unique_path_id, "reduced");
        }
        return;
    }

    resolver->mtu_bad_windows = 0;
    if (loss_permille <= SLIPSTREAM_RESOLVER_MTU_RECOVERY_LOSS_PERMILLE) {
        if (resolver->mtu_good_windows < UINT8_MAX) resolver->mtu_good_windows++;
        if (resolver->mtu_good_windows >= SLIPSTREAM_RESOLVER_MTU_GOOD_WINDOWS_TO_GROW &&
            current_mtu < client_query_payload_budget) {
            if (resolver->mtu_adjusted_at != 0 &&
                current_time - resolver->mtu_adjusted_at < SLIPSTREAM_RESOLVER_MTU_GROW_INTERVAL_US) {
                return;
            }
            size_t next_mtu = current_mtu + SLIPSTREAM_RESOLVER_MTU_GROW_STEP_BYTES;
            if (next_mtu > client_query_payload_budget) next_mtu = client_query_payload_budget;
            resolver->send_mtu = next_mtu;
            resolver->mtu_adjusted_at = current_time;
            resolver->mtu_good_windows = 0;
            slipstream_client_apply_resolver_mtu(client_ctx, resolver_index, unique_path_id, "raised");
        }
    } else {
        resolver->mtu_good_windows = 0;
    }
}

/* QUIC callbacks can run inside a batch of packets. Only release connections
 * before the next select, never from a callback or while slots refer to them. */
static void discard_connection(picoquic_cnx_t* cnx) {
    picoquic_enable_path_callbacks(cnx, 0);
    picoquic_set_callback(cnx, NULL, NULL);
    picoquic_delete_cnx(cnx);
}

static uint64_t elapsed(uint64_t now, uint64_t then) {
    return now > then ? now - then : 0;
}

static void penalize(resolver_t* resolver, uint64_t now) {
    resolver->backoff = resolver->backoff == 0 ? RESOLVER_RETRY_INITIAL_US :
        MIN(resolver->backoff * 2, RESOLVER_RETRY_MAX_US);
    resolver->retry_at = now + resolver->backoff;
}

static void report_status(slipstream_client_ctx_t* ctx, uint64_t now) {
    resolver_path_t* path = &ctx->resolvers[ctx->active_resolver_index].path;
    fprintf(stderr, "SSTREAM ready index=%zu rtt_ms=%llu verified=%zu total=%zu\n",
            ctx->active_resolver_index + 1, (unsigned long long)((path->rtt + 999) / 1000),
            ctx->verified_count, ctx->server_address_count);
    fprintf(stderr, "SSTREAM stats active=%zu loss=%llu mtu=%zu tx=%llu rx=%llu elapsed_ms=%llu paths=",
            ctx->available_count, (unsigned long long)path->loss_permille,
            ctx->resolvers[ctx->active_resolver_index].send_mtu,
            (unsigned long long)(ctx->tx_bytes - ctx->report_tx),
            (unsigned long long)(ctx->metrics_stream_data_bytes - ctx->report_rx),
            (unsigned long long)(elapsed(now, ctx->last_status) / 1000));
    for (size_t i = 0; i < ctx->server_address_count; ++i) {
        resolver_path_t* sample = &ctx->resolvers[i].path;
        if (sample->verified && elapsed(now, sample->last_rx) <= SLIPSTREAM_RESOLVER_SAMPLE_STALE_US)
            fprintf(stderr, "%zu:%llu:%llu,", i+1, (unsigned long long)((sample->rtt+999)/1000),
                    (unsigned long long)sample->loss_permille);
    }
    /* Keep the established stats prefix and path triples. No host names or
     * payloads: all details are one-based indices in this launch. */
    uint64_t queries = ctx->metrics_dns_queries - ctx->report_queries;
    uint64_t responses = ctx->metrics_dns_responses - ctx->report_responses;
    uint64_t empty = ctx->metrics_empty_responses - ctx->report_empty;
    uint64_t repeats = ctx->cnx->nb_retransmission_total;
    unsigned paced = 0;
    fprintf(stderr, " rates=");
    for (size_t i = 0; i < ctx->server_address_count; ++i) {
        resolver_path_t* sample = &ctx->resolvers[i].path;
        if (!sample->verified || elapsed(now, sample->last_rx) > SLIPSTREAM_RESOLVER_SAMPLE_STALE_US) continue;
        if (sample->share.upload_gap_us) paced++;
        fprintf(stderr, "%zu:%c:%llu:%llu:%llu:%u:%u,", i+1, "NIBSR"[sample->share.role],
                (unsigned long long)sample->up_rate, (unsigned long long)sample->down_rate,
                (unsigned long long)sample->share.upload_gap_us, sample->reply_qps, sample->reply_size);
    }
    fprintf(stderr, " queries=%llu responses=%llu empty=%llu empty_permille=%llu repeats=%llu tx_per_query=%llu direction=%u limit=%s",
            (unsigned long long)queries, (unsigned long long)responses, (unsigned long long)empty,
            (unsigned long long)(responses ? empty * 1000 / responses : 0),
            (unsigned long long)elapsed(repeats, ctx->report_repeats),
            (unsigned long long)(queries ? (ctx->tx_bytes - ctx->report_tx) / queries : 0), ctx->direction,
            paced ? "loss" : ctx->path_budget == 1 ? "idle" :
            ctx->available_count < ctx->verified_count ? "standby" :
            ctx->verified_count < ctx->path_budget ? "paths" : "none");
    if (ctx->tuning) {
        const slipstream_window_t* result = ctx->direction == SS_UPLOAD ?
            &ctx->up_tier.previous : &ctx->down_tier.previous;
        if (result->paths == ctx->available_count)
            fprintf(stderr, " tuned=%s:%llu:%llu", ctx->tuning == SS_SHARED ? "shared" :
                ctx->tuning == SS_SCALING ? "scaling" : "open",
                (unsigned long long)result->rate, (unsigned long long)result->efficiency);
        ctx->tuning = 0;
    }
    fputc('\n', stderr);
    ctx->report_repeats = repeats;
    ctx->report_queries = ctx->metrics_dns_queries;
    ctx->report_responses = ctx->metrics_dns_responses;
    ctx->report_empty = ctx->metrics_empty_responses;
    ctx->report_tx = ctx->tx_bytes;
    ctx->report_rx = ctx->metrics_stream_data_bytes;
    ctx->last_status = now;
}

static void start_search(slipstream_client_ctx_t* ctx, uint64_t now) {
    bool was_ready = ctx->ready;
    if (ctx->cnx != NULL) {
        /* QUIC streams cannot be replayed into another connection. Never drop
         * local sockets which have not yet been assigned a stream, though. */
        slipstream_client_stream_ctx_t* stream = ctx->first_stream;
        while (stream != NULL) {
            slipstream_client_stream_ctx_t* next = stream->next_stream;
            if (stream->stream_id != UINT64_MAX) slipstream_client_free_stream_ctx(ctx, stream);
            stream = next;
        }
        discard_connection(ctx->cnx);
        ctx->cnx = NULL;
    }
    ctx->ready = false;
    ctx->reconnect_pending = false;
    ctx->energy_policy_sent = false;
    ctx->next_launch = now;
    ctx->next_liveness = 0;
    ctx->verified_count = ctx->available_count = 0;
    ctx->last_activity = ctx->burst_until = ctx->bulk_until = 0;
    ctx->traffic_window = ctx->traffic_bytes = 0;
    ctx->upload_sample_at = ctx->poll_recover_until = 0;
    ctx->last_measure = ctx->direction = ctx->slow_direction = ctx->tuning = 0;
    ctx->pending_short = (slipstream_short_t){0};
    ctx->up_tier = ctx->down_tier = (slipstream_tier_t){0};
    ctx->path_budget = SLIPSTREAM_LEGACY_PATHS;
    ctx->last_status = now;
    ctx->report_tx = ctx->tx_bytes;
    ctx->report_rx = ctx->metrics_stream_data_bytes;
    ctx->report_repeats = 0;
    ctx->report_queries = ctx->metrics_dns_queries;
    ctx->report_responses = ctx->metrics_dns_responses;
    ctx->report_empty = ctx->metrics_empty_responses;
    ctx->demand_since = 0;
    slipstream_client_use_legacy_queries(ctx);
    for (size_t i = 0; i < ctx->server_address_count; ++i) {
        resolver_t* resolver = &ctx->resolvers[i];
        resolver->warm_rank = 0;
        resolver->attempted = false;
        resolver->qualified = false;
        /* A tunnel that was working must not come back only after the
         * exponential backoff of unrelated earlier failures. */
        if (was_ready) resolver->backoff = resolver->retry_at = 0;
        resolver->path = (resolver_path_t){ .id = SLIPSTREAM_RESOLVER_PATH_ID_UNKNOWN };
        resolver->mtu_good_windows = 0;
        resolver->mtu_bad_windows = 0;
        resolver->send_mtu = slipstream_client_clamp_connect_mtu(resolver->send_mtu);
    }
    if (ctx->last_good < ctx->server_address_count && ctx->resolvers[ctx->last_good].retry_at <= now)
        ctx->cursor = ctx->last_good;
    fprintf(stderr, "SSTREAM searching total=%zu\n", ctx->server_address_count);
}

static void clear_attempt(resolver_attempt_t* slot) {
    discard_connection(slot->cnx);
    *slot = (resolver_attempt_t){0};
}

/* A handoff clears old failures, not in-flight handshakes. Preserve their
 * ownership of the resolver slot so the next round cannot launch duplicates. */
static void reset_probe_history(slipstream_client_ctx_t* ctx) {
    for (size_t i = 0; i < ctx->server_address_count; ++i) {
        resolver_t* resolver = &ctx->resolvers[i];
        resolver->backoff = resolver->retry_at = 0;
        resolver->warm_rank = 0;
        resolver->proven = resolver->attempted = false;
    }
    for (size_t i = 0; i < SLIPSTREAM_MAX_RESOLVER_PATHS; ++i) {
        resolver_attempt_t* slot = &ctx->attempts[i];
        if (slot->cnx) ctx->resolvers[slot->index].attempted = true;
    }
}

static void race_resolvers(picoquic_quic_t* quic, slipstream_client_ctx_t* ctx, uint64_t now) {
    const size_t limit = MIN(ctx->server_address_count,
        ctx->energy_saving_multipath ? 2u : SLIPSTREAM_MAX_RESOLVER_PATHS);
    bool background = ctx->ready && ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE &&
        ctx->available_count >= 2 && elapsed(now, ctx->last_progress) < 1000000 &&
        !(ctx->direction & SS_UPLOAD);
    resolver_attempt_t* empty = NULL;
    size_t busy = 0;
    for (size_t i = 0; i < limit; ++i) {
        resolver_attempt_t* slot = &ctx->attempts[i];
        if (slot->cnx != NULL && ctx->ready && slot->cnx->cnx_state == picoquic_state_ready) {
            ctx->resolvers[slot->index].qualified = true;
            clear_attempt(slot);
            ctx->next_probe = now;
        }
        if (slot->cnx != NULL) {
            picoquic_cnx_t* cnx = slot->cnx;
            /* path->received counts 1-RTT only. In particular a peer can
             * terminate the handshake before even the first received packet
             * is recorded. A close is not evidence that the MTU is too big. */
            bool closed = cnx->cnx_state >= picoquic_state_disconnecting;
            bool progress = cnx->nb_packets_received > 0 ||
                cnx->cnx_state >= picoquic_state_client_handshake_start;
            uint64_t timeout = progress || ctx->server_address_count == 1 ?
                RESOLVER_HANDSHAKE_TIMEOUT_US : RESOLVER_SILENT_TIMEOUT_US;
            if (!progress && !ctx->ready && ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE &&
                ctx->server_address_count > limit) timeout = 1500000;
            /* A completely silent background handshake must not block untried
             * entries in a large catalogue. Keep full time for a known path,
             * any handshake progress, or reconnects during an outage. */
            if (background && !progress && !ctx->resolvers[slot->index].proven &&
                ctx->server_address_count > limit) timeout = 1500000;
            uint64_t age = elapsed(now, slot->started);
            if (closed || age >= timeout) {
                resolver_t* failed = &ctx->resolvers[slot->index];
                if (!closed && !progress) {
                    /* Only silence triggers the Android resolver cooldown. */
                    fprintf(stderr, "SSTREAM failed index=%zu\n", slot->index + 1);
                    if (!ctx->ready) slipstream_client_note_resolver_connect_timeout(ctx, slot->index, now);
                    penalize(failed, now);
                    if (ctx->server_address_count == 1) failed->retry_at = now + 1000000;
                } else {
                    /* Keep background probes conservative. During an outage
                     * retry a transient refusal promptly, but back off if it persists. */
                    if (ctx->ready) penalize(failed, now);
                    else {
                        failed->backoff = failed->backoff ?
                            MIN(failed->backoff * 2, RESOLVER_HANDSHAKE_RETRY_MAX_US) : 1000000u;
                        failed->retry_at = now + failed->backoff;
                    }
                    fprintf(stderr, "SSTREAM handshake index=%zu event=%s ms=%llu state=%d local=%llu remote=%llu app=%llu packets=%llu retry_ms=%llu\n",
                        slot->index + 1, closed ? "closed" : "timeout", (unsigned long long)(age / 1000),
                        (int)cnx->cnx_state, (unsigned long long)cnx->local_error,
                        (unsigned long long)cnx->remote_error, (unsigned long long)cnx->remote_application_error,
                        (unsigned long long)cnx->nb_packets_received, (unsigned long long)(failed->backoff / 1000));
                }
                clear_attempt(slot);
            }
        }
        if (slot->cnx != NULL) busy++;
        else if (empty == NULL) empty = slot;
    }
    if (ctx->ready) {
        /* Independent, bounded QUIC handshakes screen unknown DNS servers.
         * Never churn PATH_CHALLENGE / CID state on the live tunnel just
         * because a long list contains many black holes. */
        size_t capacity = MIN(limit, ctx->cnx->remote_parameters.initial_max_path_id + 1);
        capacity = MIN(capacity, ctx->path_budget);
        size_t used = (size_t)ctx->cnx->nb_paths + busy;
        if (used >= capacity) return;
        for (size_t i = 0; i < ctx->server_address_count; ++i) used += ctx->resolvers[i].qualified;
        if (ctx->energy_saving_multipath || !ctx->cnx->is_multipath_enabled || used >= capacity) return;
    }
    if (empty == NULL || now < ctx->next_launch || busy >= SLIPSTREAM_LEGACY_PATHS) return;

    /* Preserve the provider's first slot. Let at most two recent peers
     * race it; hints never count as a successful handshake. */
    bool warm = ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE && !ctx->ready && busy > 0 && busy < 3;
    size_t index = SIZE_MAX;
    uint64_t retry = UINT64_MAX;
    for (size_t n = 0; n < ctx->server_address_count; ++n) {
        size_t i = (ctx->cursor + n) % ctx->server_address_count;
        resolver_t* resolver = &ctx->resolvers[i];
        if (resolver->qualified || resolver->path.id != SLIPSTREAM_RESOLVER_PATH_ID_UNKNOWN) continue;
        if (resolver->retry_at > now) {
            if (resolver->retry_at < retry) retry = resolver->retry_at;
        } else if (!resolver->attempted) {
            if (index == SIZE_MAX) index = i;
            if (warm) {
                unsigned prior = ctx->resolvers[index].warm_rank;
                if (resolver->warm_rank && (!prior || resolver->warm_rank < prior)) index = i;
            } else if (!background || resolver->proven) {
                index = i;
                break;
            }
        } else {
            /* A fast refusal may cool down while the rest of the catalogue
             * is being tried. Do not wait for a silent peer's longer delay. */
            retry = MIN(retry, now + 1000);
        }
    }
    if (index == SIZE_MAX) {
        /* Never increase a global delay between fresh candidates. Back off
         * only when every remaining candidate has failed this round. */
        if (busy == 0) {
            for (size_t i = 0; i < ctx->server_address_count; ++i) ctx->resolvers[i].attempted = false;
            ctx->next_launch = MIN(retry, now + 30000000);
            if (retry == UINT64_MAX) ctx->next_launch = now + 1000000;
        } else ctx->next_launch = now + 250000;
        return;
    }
    resolver_t* resolver = &ctx->resolvers[index];
    /* First visits still race. Stagger repeat probes of silent routes only,
     * without slowing a returning verified peer or an emergency search. */
    bool retry_silent = background && resolver->backoff && !resolver->proven;
    if (retry_silent && busy >= 2) {
        ctx->next_launch = now + 250000;
        return;
    }
    resolver->attempted = true;
    resolver->retry_at = 0;
    if (!warm || !resolver->warm_rank || index == ctx->cursor)
        ctx->cursor = (index + 1) % ctx->server_address_count;
    uint64_t stagger = RESOLVER_STAGGER_US;
    if (ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE) {
        if (!ctx->ready) {
            stagger = busy < 2 ? 80000 : 45000;
            if (busy < 2) {
                for (size_t j = 0; j < ctx->server_address_count; ++j) {
                    if (ctx->resolvers[j].warm_rank && !ctx->resolvers[j].attempted) {
                        stagger = 25000;
                        break;
                    }
                }
            }
        } else if (retry_silent) stagger = 500000;
        else if (now < ctx->bulk_until) stagger = 70000;
    }
    ctx->next_launch = now + stagger;
    fprintf(stderr, "Client resolver connect attempt: index=%zu/%zu\n", index + 1, ctx->server_address_count);
    empty->index = index;
    empty->started = now;
    if (slipstream_connect(&ctx->server_addresses[index].server_address, quic, &empty->cnx, ctx) != 0) {
        penalize(resolver, now);
        return;
    }
    slipstream_client_set_path_mtu(empty->cnx->path[0], resolver->send_mtu);
}

static bool claim_connection(slipstream_client_ctx_t* ctx, picoquic_cnx_t* cnx, uint64_t now) {
    if (ctx->cnx != NULL) return false;
    for (size_t i = 0; i < SLIPSTREAM_MAX_RESOLVER_PATHS; ++i) {
        resolver_attempt_t* slot = &ctx->attempts[i];
        if (slot->cnx != cnx) continue;
        ctx->active_resolver_index = slot->index;
        ctx->cnx = cnx;
        ctx->ready = true;
        ctx->last_progress = now;
        ctx->next_probe = now;
        ctx->next_health = now;
        ctx->next_selection = now + ctx->resolver_reselection_interval_us;
        resolver_t* resolver = &ctx->resolvers[slot->index];
        resolver->backoff = resolver->retry_at = 0;
        resolver->proven = true;
        resolver->path.id = cnx->path[0]->unique_path_id;
        resolver->path.share.query_limit = (unsigned)resolver->send_mtu;
        cnx->path[0]->app_path_ctx = &resolver->path.share;
        resolver->path.last_rx = now;
        ctx->verified_count = ctx->available_count = 1;
        resolver->path.rtt = cnx->path[0]->rtt_sample;
        *slot = (resolver_attempt_t){0};
        report_status(ctx, now);
        return true;
    }
    return false;
}

static void sample_path(slipstream_client_ctx_t* ctx, size_t index, picoquic_path_t* path, uint64_t now) {
    resolver_t* resolver = &ctx->resolvers[index];
    resolver_path_t* sample = &resolver->path;
    if (sample->id != path->unique_path_id)
        *sample = (resolver_path_t){ .id = path->unique_path_id };
    /* smoothed_rtt starts at 250ms even on a black hole. Only received
     * 1-RTT packets count; merely sending a challenge is not progress. */
    if (!path->challenge_verified || path->path_is_demoted || path->challenge_failed ||
        path->received == 0 || (path->rtt_sample == 0 && path->rtt_min == 0)) {
        sample->verified = false;
        return;
    }
    if (sample->rx_bytes != path->received) {
        sample->rx_bytes = path->received;
        sample->last_rx = now;
        sample->rtt = path->smoothed_rtt == PICOQUIC_INITIAL_RTT && path->rtt_min ?
            path->rtt_min : path->smoothed_rtt;
        ctx->last_progress = now;
        resolver->proven = true;
        if (!sample->verified) {
            resolver->retry_at = resolver->backoff = 0;
            sample->verified = true;
        }
    }
    /* Both counters use QUIC packet lengths before checksum overhead. The
     * wire byte counters include the authentication tag and pure polls that
     * expire without a loss notification. Never infer zero loss from RX > TX:
     * even a busy download can have a failing return path. */
    sample->cwin = path->cwin;
    if (!sample->loss_since || path->nb_losses_found < sample->lost_packets ||
        path->delivered < sample->delivered_bytes ||
        path->total_bytes_lost < sample->lost_bytes) {
        sample->loss_since = now;
        sample->lost_packets = path->nb_losses_found;
        sample->lost_bytes = path->total_bytes_lost;
        sample->delivered_bytes = path->delivered;
        sample->loss_permille = 0;
        sample->bad_windows = resolver->mtu_bad_windows = resolver->mtu_good_windows = 0;
        return;
    }
    uint64_t packets = path->nb_losses_found - sample->lost_packets;
    uint64_t lost = path->total_bytes_lost - sample->lost_bytes;
    uint64_t delivered = path->delivered - sample->delivered_bytes;
    uint64_t total = lost + delivered;
    uint64_t age = elapsed(now, sample->loss_since);
    /* A path in PTO can have credit for just one packet per second.
     * Close the sample even if it still contains earlier ACKs. Otherwise
     * a few successful polls can mask the next three full-size losses
     * until the six-second stall deadline. Keep the delivery and size
     * checks below: a PTO alone is not evidence of an MTU problem. */
    bool timed_out = lost && path->nb_retransmit && path->nb_mtu_losses;
    bool blocked = timed_out && !delivered;
    if (!total || age < 1000000 || (!timed_out && total < 4 * path->send_mtu && age < 5000000)) return;
    sample->loss_permille = lost * 1000 / total;
    sample->lost_packets = path->nb_losses_found;
    sample->loss_since = now;
    sample->lost_bytes = path->total_bytes_lost;
    sample->delivered_bytes = path->delivered;
    if (sample->loss_permille >= SLIPSTREAM_RESOLVER_BAD_LOSS_PERMILLE) {
        if (sample->bad_windows < UINT8_MAX) sample->bad_windows++;
    } else sample->bad_windows = 0;
    /* picoquic counts timer losses even for short packets as MTU losses.
     * Compare the mean lost packet size with this resolver's actual limit.
     * Substantial delivery despite losses suggests congestion rather than
     * a size limit. Keep the loss signal for ranking in either case. */
    if (sample->loss_permille >= SLIPSTREAM_RESOLVER_MTU_SHARP_LOSS_PERMILLE) {
        size_t tag = picoquic_get_checksum_length(ctx->cnx, picoquic_epoch_1rtt);
        uint64_t mean = packets ? lost / packets + tag : 0;
        if (mean * 10 < resolver->send_mtu * 9 || !path->nb_mtu_losses ||
            (delivered >= 2 * resolver->send_mtu && sample->loss_permille < 900)) {
            resolver->mtu_bad_windows = resolver->mtu_good_windows = 0;
            return;
        }
    }
    slipstream_client_maybe_adapt_resolver_mtu(ctx, index, sample->id, now, blocked);
}

static void fill_paths(slipstream_client_ctx_t* ctx, uint64_t now) {
    picoquic_cnx_t* cnx = ctx->cnx;
    if (ctx->energy_saving_multipath || !cnx->is_multipath_enabled || now < ctx->next_probe) return;
    size_t limit = MIN(SLIPSTREAM_MAX_RESOLVER_PATHS, cnx->remote_parameters.initial_max_path_id + 1);
    limit = MIN(limit, ctx->path_budget);
    if ((size_t)cnx->nb_paths >= limit || (size_t)cnx->nb_paths >= ctx->server_address_count) {
        ctx->next_probe = ctx->next_health;
        return;
    }
    ctx->next_probe = now + 1000000;
    for (size_t n = 0; n < ctx->server_address_count; ++n) {
        size_t i = (ctx->cursor + n) % ctx->server_address_count;
        resolver_t* resolver = &ctx->resolvers[i];
        if (!resolver->qualified) continue;
        int pi = -1;
        int rc = picoquic_probe_new_path_ex(cnx, (struct sockaddr*)&ctx->server_addresses[i].server_address,
            (struct sockaddr*)&cnx->path[0]->local_addr, 0, now, 0, &pi);
        /* No peer CID yet is not a failure of this resolver. */
        if (rc != 0 || pi < 0 || pi >= cnx->nb_paths) {
            ctx->next_probe = now + 300000;
            return;
        }
        resolver->path = (resolver_path_t){ .id = cnx->path[pi]->unique_path_id };
        resolver->qualified = false;
        ctx->next_probe = now + (now < ctx->bulk_until ? 70000 : RESOLVER_STAGGER_US);
        slipstream_client_apply_resolver_mtu(ctx, i, resolver->path.id, "applied");
        picoquic_reinsert_by_wake_time(cnx->quic, cnx, now);
        break;
    }
}

/* Prevent a newly promoted reserve with an empty delivery history from
 * flooding a reduced pool. Allow headroom above the observed response rate. */
static uint64_t pool_gap(const slipstream_tier_t* t) {
    if (!t->cap || !t->reply_rate) return 0;
    return MIN(48000u, 750000u * t->cap / t->reply_rate);
}

/* Sample between batches, without scheduling extra wakeups or speeding up
 * the independent path-count trials. A new resolver needs its own baseline. */
static void pace_queries(slipstream_client_ctx_t* ctx, uint64_t now) {
    uint64_t dt = elapsed(now, ctx->upload_sample_at);
    if (ctx->upload_sample_at && dt < SLIPSTREAM_UPLOAD_SAMPLE_US) return;
    uint64_t tx = ctx->tx_bytes - ctx->upload_tx;
    /* Only pace sustained uploads (5 kB/s) in the existing bulk tier.
     * Do not interpret stale samples after idle or a handoff as demand. */
    bool upload = ctx->upload_sample_at && now < ctx->bulk_until &&
        dt <= 3 * SLIPSTREAM_UPLOAD_SAMPLE_US && tx >= dt * 5000 / 1000000;
    bool download = !upload && ctx->direction == SS_DOWNLOAD && now < ctx->bulk_until &&
        ctx->available_count >= 2 && ctx->available_count <= 3;
    bool interrupted = false;
    ctx->upload_sample_at = now;
    ctx->upload_tx = ctx->tx_bytes;
    for (int pi = 0; pi < ctx->cnx->nb_paths; ++pi) {
        picoquic_path_t* path = ctx->cnx->path[pi];
        size_t i = slipstream_client_find_resolver_by_path_id(ctx, ctx->cnx, path->unique_path_id);
        if (i == SIZE_MAX) continue;
        resolver_path_t* sample = &ctx->resolvers[i].path;
        bool eligible = sample->id == path->unique_path_id && path->challenge_verified &&
            !path->path_is_standby && !path->path_is_demoted && !path->challenge_failed;
        uint64_t replies = sample->share.rx.replies;
        if (download && eligible && slipstream_poll_interrupted(&sample->polls, now,
                path->pkt_ctx.send_sequence, replies)) interrupted = true;
        sample->share.poll_gap_us = slipstream_poll_interval(&sample->polls, now,
            path->pkt_ctx.send_sequence, replies, sample->share.poll_gap_us,
            eligible && sample->share.download && download && now >= ctx->poll_recover_until);
        sample->share.upload_gap_us = slipstream_upload_interval(&sample->upload, now,
            path->delivered, path->total_bytes_lost, path->send_mtu, sample->share.upload_gap_us,
            upload && eligible);
        if (eligible && upload && ctx->direction == SS_UPLOAD)
            sample->share.upload_gap_us = MAX(sample->share.upload_gap_us, pool_gap(&ctx->up_tier));
    }
    if (interrupted) {
        /* Release all paths in this batch, including those sampled first. */
        ctx->poll_recover_until = now + 8 * SLIPSTREAM_UPLOAD_SAMPLE_US;
        for (int pi = 0; pi < ctx->cnx->nb_paths; ++pi) {
            slipstream_share_t* share = ctx->cnx->path[pi]->app_path_ctx;
            if (share) share->poll_gap_us = 0;
        }
    }
}

/* Sample only steady intervals. ACKed bytes reflect upload delivery, while
 * received QUIC bytes estimate the return capacity of a resolver. */
static void measure_delivery(slipstream_client_ctx_t* ctx, uint64_t now) {
    uint64_t dt = elapsed(now, ctx->last_measure);
    if (dt < 900000) return;
    uint64_t tx = ctx->tx_bytes - ctx->measure_tx;
    uint64_t rx = ctx->metrics_stream_data_bytes - ctx->measure_rx;
    uint64_t queries = ctx->metrics_dns_queries - ctx->measure_queries;
    uint64_t replies = ctx->metrics_dns_responses - ctx->measure_replies;
    ctx->measure_queries = ctx->metrics_dns_queries;
    ctx->measure_replies = ctx->metrics_dns_responses;
    ctx->measure_tx = ctx->tx_bytes;
    ctx->measure_rx = ctx->metrics_stream_data_bytes;
    bool fresh = ctx->last_measure && dt <= 2500000;
    ctx->last_measure = now;
    /* Concurrent transfers must not turn off pacing or discard the slower
     * direction's samples. A shared path stays available if either needs it. */
    uint64_t up_bps = fresh ? tx * 1000000 / dt : 0;
    uint64_t down_bps = fresh ? rx * 1000000 / dt : 0;
    unsigned slow = (up_bps >= 4096 ? SS_UPLOAD : 0) | (down_bps >= 4096 ? SS_DOWNLOAD : 0);
    if (slow & ctx->slow_direction) ctx->bulk_until = now + 8000000;
    ctx->slow_direction = slow;
    ctx->direction = now < ctx->bulk_until ? slow : 0;
    uint64_t total_rtt = 0;
    unsigned measured = 0;
    for (int pi = 0; pi < ctx->cnx->nb_paths; ++pi) {
        picoquic_path_t* path = ctx->cnx->path[pi];
        size_t i = slipstream_client_find_resolver_by_path_id(ctx, ctx->cnx, path->unique_path_id);
        if (i == SIZE_MAX) continue;
        resolver_path_t* sample = &ctx->resolvers[i].path;
        uint64_t replies = sample->share.rx.replies;
        unsigned size = slipstream_rx_size(&sample->share.rx);
        sample->reply_qps = sample->reply_size = 0;
        if (fresh && sample->verified && path->challenge_verified && !path->path_is_demoted &&
            !path->challenge_failed && !path->path_is_standby && sample->measured == now - dt &&
            sample->id == path->unique_path_id && replies >= sample->last_replies + 8 &&
            size && ctx->direction == SS_DOWNLOAD) {
            sample->reply_qps = (unsigned)MIN(10000u, (replies - sample->last_replies) * 1000000 / dt);
            sample->reply_size = size;
        }
        sample->last_replies = replies;
        if (sample->measured && sample->id == path->unique_path_id && !path->path_is_standby &&
            path->delivered >= sample->last_delivered && path->received >= sample->last_received) {
            if (sample->verified && !path->path_is_demoted && path->challenge_verified &&
                !path->challenge_failed && sample->rtt && path->received > sample->last_received) {
                total_rtt += sample->rtt;
                measured++;
            }
            uint64_t up = (path->delivered - sample->last_delivered) * 1000000 / dt;
            uint64_t down = (path->received - sample->last_received) * 1000000 / dt;
            if (ctx->direction & SS_UPLOAD) sample->up_rate = (sample->up_rate * 2 + up) / 3;
            if (ctx->direction & SS_DOWNLOAD) sample->down_rate = (sample->down_rate * 2 + down) / 3;
        }
        sample->last_delivered = path->delivered;
        sample->last_received = path->received;
        sample->measured = now;
    }
    unsigned maximum = (unsigned)MIN(ctx->server_address_count,
        MIN(SLIPSTREAM_MAX_RESOLVER_PATHS, ctx->cnx->remote_parameters.initial_max_path_id + 1));
    bool upload = ctx->direction == SS_UPLOAD;
    slipstream_window_t window = {
        .paths = (unsigned)ctx->available_count,
        .rate = upload ? up_bps : down_bps,
        .replies = replies * 1000000 / dt,
        .efficiency = queries ? (upload ? tx : rx) / queries : 0,
        .rtt = measured ? total_rtt / measured : 0,
        .qloss = queries > replies ? (queries - replies) * 1000 / queries : 0
    };
    bool usable = queries >= 24 && measured >= 2 && now < ctx->bulk_until;
    unsigned up = slipstream_tier(&ctx->up_tier, now, window, maximum, usable && upload);
    unsigned down = slipstream_tier(&ctx->down_tier, now, window, maximum, usable && ctx->direction == SS_DOWNLOAD);
    ctx->tuning = upload ? up : down;
}

/* An open local TCP socket is not necessarily a pending upload. In low
 * power mode QUIC keepalive can be longer than the active stall timer.
 * Check real stream state only when the watchdog would otherwise fire. */
static bool waiting_for_upload(slipstream_client_ctx_t* ctx) {
    for (slipstream_client_stream_ctx_t* s = ctx->first_stream; s; s = s->next_stream) {
        if (s->set_active || s->stream_id == UINT64_MAX) return true;
        picoquic_stream_head_t* head = picoquic_find_stream(ctx->cnx, s->stream_id);
        if (head && (head->is_active || (head->sent_offset &&
            !picoquic_check_sack_list(&head->sack_list, 0, head->sent_offset - 1)))) return true;
    }
    return false;
}

static void adaptive_hints(slipstream_client_ctx_t* ctx, uint64_t now) {
    if (!ctx->control) return;
    unsigned hint = __atomic_load_n(&ctx->pending_hint, __ATOMIC_RELAXED);
    if (hint != ctx->power_hint) {
        bool waking = ctx->power_hint == 'L' && hint != 'L';
        ctx->power_hint = hint;
        if (waking && ctx->first_stream) {
            /* A newly readable socket may already be marked active in the
             * same batch as the wake hint. Do not charge the preceding
             * background idle time to that new request. */
            if (elapsed(now, ctx->last_activity) >= RESOLVER_STALL_US)
                ctx->demand_since = now;
            slipstream_client_note_poll_activity(ctx);
        }
        ctx->active_poll_interval_max_us = hint == 'L' ? 4500000 : hint == 'C' ? 1000000 : 2000000;
        ctx->active_poll_interval_us = MIN(ctx->active_poll_interval_us, ctx->active_poll_interval_max_us);
        if (hint == 'L' && ctx->first_stream && elapsed(now, ctx->last_activity) >= 800000 &&
            !waiting_for_upload(ctx)) {
            ctx->active_poll_interval_us = ctx->active_poll_interval_max_us;
            picoquic_set_app_wake_time(ctx->cnx, now + ctx->active_poll_interval_us);
        }
        if (ctx->keep_alive_interval == 5000) picoquic_enable_keep_alive(ctx->cnx, hint == 'L' ? 8000000 : 5000000);
        ctx->next_health = now;
        fprintf(stderr, "SSTREAM power mode=%c\n", (int)hint);
    }
    if (!__atomic_exchange_n(&ctx->network_changed, 0, __ATOMIC_RELAXED)) return;
    /* Keep a working primary. Revalidate backups on the new route, and let
     * the existing health watchdog reconnect only if progress really stops. */
    ctx->next_probe = ctx->next_health = ctx->next_launch = ctx->next_selection = now;
    ctx->last_progress = now;
    ctx->pending_short = (slipstream_short_t){0};
    ctx->upload_sample_at = ctx->poll_recover_until = 0;
    ctx->last_measure = ctx->direction = ctx->slow_direction = ctx->tuning = 0;
    ctx->up_tier = ctx->down_tier = (slipstream_tier_t){0};
    reset_probe_history(ctx);
    for (size_t i = 0; i < ctx->server_address_count; ++i) {
        resolver_t* resolver = &ctx->resolvers[i];
        resolver->path.bad_windows = resolver->path.slow = 0;
        resolver->path.up_rate = resolver->path.down_rate = resolver->path.loss_permille = 0;
        resolver->path.measured = resolver->path.loss_since = 0;
        resolver->path.reserve_until = 0;
        resolver->path.share.rx = (slipstream_rx_t){0};
        resolver->path.last_replies = resolver->path.reply_size = resolver->path.reply_qps = 0;
        resolver->path.share.quiet_until = 0;
        resolver->path.share.role = SS_NORMAL;
        resolver->path.upload = (slipstream_upload_sample_t){0};
        resolver->path.share.upload_gap_us = 0;
        resolver->path.share.poll_gap_us = 0;
        resolver->path.share.download = false;
        resolver->path.polls = (slipstream_poll_sample_t){0};
        resolver->path.probe_progress = resolver->path.last_empty = 0;
    }
    for (int i = 0; i < ctx->cnx->nb_paths; ++i) {
        picoquic_path_t* p = ctx->cnx->path[i];
        if (p->path_is_standby && !p->path_is_demoted && !p->challenge_failed &&
            p->unique_path_id != ctx->resolvers[ctx->active_resolver_index].path.id)
            picoquic_set_path_challenge(ctx->cnx, i, now);
    }
    ctx->cnx->is_poll_requested = 1;
    picoquic_reinsert_by_wake_time(ctx->cnx->quic, ctx->cnx, now);
    fprintf(stderr, "SSTREAM network recheck\n");
}

/* A path with outstanding retransmissions can retain stream frames even
 * when another path is answering. Only recover between packet batches, and
 * keep at least one recently progressing verified route untouched. */
static void recheck_silent_paths(slipstream_client_ctx_t* ctx, uint64_t now) {
    picoquic_cnx_t* cnx = ctx->cnx;
    if (now < ctx->next_liveness || !ctx->first_stream || !cnx->is_multipath_enabled ||
        cnx->nb_paths < 2 || cnx->cnx_state != picoquic_state_ready) return;
    ctx->next_liveness = now + 200000;
    uint64_t freshest = 0;
    size_t quiet[SLIPSTREAM_MAX_RESOLVER_PATHS], quiet_count = 0;
    size_t pending[SLIPSTREAM_MAX_RESOLVER_PATHS];
    size_t count = 0;
    for (int pi = 0; pi < cnx->nb_paths; ++pi) {
        picoquic_path_t* path = cnx->path[pi];
        if (!path->challenge_verified || path->challenge_failed || path->path_is_demoted ||
            !path->p_remote_cnxid || path->path_is_standby) continue;
        size_t i = slipstream_client_find_resolver_by_path_id(ctx, cnx, path->unique_path_id);
        if (i == SIZE_MAX) continue;
        resolver_path_t* sample = &ctx->resolvers[i].path;
        if (!sample->verified || sample->id != path->unique_path_id) continue;
        /* The connection-wide receive timestamp includes unrelated paths.
         * Compare per-path QUIC receive/ACK times, not the sampling time:
         * several paths can stop responding in the same sampling period. */
        picoquic_sack_item_t* last = picoquic_sack_last_item(&path->ack_ctx.sack_list);
        uint64_t progress = path->pkt_ctx.highest_acknowledged_time;
        if (last && last->time_created > progress) progress = last->time_created;
        if (progress > sample->probe_progress) {
            sample->probe_progress = progress;
            sample->probe_sequence = path->pkt_ctx.send_sequence;
        }
        if (!sample->probe_progress) continue;
        uint64_t age = elapsed(now, sample->probe_progress);
        freshest = MAX(freshest, sample->probe_progress);
        /* Poll packets can expire without incrementing nb_retransmit. Do
         * not mistake a quiet path for a broken one: require either a PTO
         * or several packets sent since the last authenticated progress. */
        uint64_t seq = path->pkt_ctx.send_sequence;
        bool unanswered = seq >= sample->probe_sequence && seq - sample->probe_sequence >= 3;
        if (!path->nb_retransmit && !unanswered) continue;
        if (ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE && unanswered &&
            age >= MAX(350000u, 3 * path->smoothed_rtt) && quiet_count < SLIPSTREAM_MAX_RESOLVER_PATHS)
            quiet[quiet_count++] = i;
        if (age < MAX(750000u, 6 * path->smoothed_rtt)) continue;
        if (age < 1800000 && elapsed(now, sample->last_empty) < 600000) continue;
        if (count < SLIPSTREAM_MAX_RESOLVER_PATHS) pending[count++] = i;
    }
    if (elapsed(now, freshest) < 200000) {
        for (size_t n = 0; n < quiet_count; ++n) {
            resolver_path_t* sample = &ctx->resolvers[quiet[n]].path;
            sample->share.quiet_until = now + 250000;
        }
    }
    if (!count || elapsed(now, freshest) > 1800000) return;
    bool changed = false;
    for (size_t n = 0; n < count; ++n) {
        size_t i = pending[n];
        resolver_path_t* sample = &ctx->resolvers[i].path;
        if (sample->probe_progress >= freshest) continue;
        int pi = picoquic_get_path_id_from_unique(cnx, sample->id);
        if (pi < 0) continue;
        picoquic_set_path_challenge(cnx, pi, now);
        picoquic_retransmit_demoted_path(cnx, cnx->path[pi], now);
        sample->probe_sequence = cnx->path[pi]->pkt_ctx.send_sequence;
        changed = true;
        fprintf(stderr, "SSTREAM recheck index=%zu pto=%llu\n", i + 1,
                (unsigned long long)cnx->path[pi]->nb_retransmit);
    }
    if (changed) {
        ctx->next_health = now;
        picoquic_reinsert_by_wake_time(cnx->quic, cnx, now);
    }
}

/* Neither single-direction trial is valid during duplex traffic. */
static unsigned learned_cap(const slipstream_client_ctx_t* ctx) {
    return ctx->direction == SS_UPLOAD ? ctx->up_tier.cap :
           ctx->direction == SS_DOWNLOAD ? ctx->down_tier.cap : 0;
}

static void maintain_paths(slipstream_client_ctx_t* ctx, uint64_t now) {
    picoquic_cnx_t* cnx = ctx->cnx;
    if (ctx->first_stream == NULL) ctx->demand_since = 0;
    else if (!ctx->demand_since) ctx->demand_since = now;
    bool adaptive = ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE;
    if (adaptive) {
        adaptive_hints(ctx, now);
        bool idle = !ctx->last_activity || elapsed(now, ctx->last_activity) >=
            (ctx->power_hint == 'L' ? 9000000u : 12000000u);
        size_t budget = idle ? 1 : (now < ctx->bulk_until ? SLIPSTREAM_MAX_RESOLVER_PATHS : 3);
        unsigned learned = learned_cap(ctx);
        if (learned) budget = MIN(budget, learned);
        if (budget != ctx->path_budget) {
            if (budget > ctx->path_budget) ctx->next_launch = ctx->next_probe = now;
            ctx->path_budget = budget;
            ctx->next_health = now;
        }
    }
    if (adaptive) pace_queries(ctx, now);
    recheck_silent_paths(ctx, now);
    if (now < ctx->next_health) return;
    if (adaptive) measure_delivery(ctx, now);
    ctx->next_health = now + (adaptive && ctx->path_budget == 1 && ctx->first_stream == NULL ?
        5000000 : ctx->resolver_health_interval_us);
    size_t cap = ctx->path_budget;
    unsigned wanted = learned_cap(ctx);
    if (wanted) cap = MIN(cap, wanted);
    size_t count = 0;
    size_t best = SIZE_MAX;
    size_t live = SIZE_MAX;
    uint64_t best_score = UINT64_MAX;
    uint64_t active_score = UINT64_MAX;
    uint64_t fastest = UINT64_MAX, peak_up = 0, peak_down = 0;
    size_t ranked[SLIPSTREAM_MAX_RESOLVER_PATHS];
    uint64_t scores[SLIPSTREAM_MAX_RESOLVER_PATHS];
    for (int pi = 0; pi < cnx->nb_paths; ++pi) {
        picoquic_path_t* path = cnx->path[pi];
        size_t i = slipstream_client_find_resolver_by_path_id(ctx, cnx, path->unique_path_id);
        if (i == SIZE_MAX) continue;
        sample_path(ctx, i, path, now);
        resolver_path_t* sample = &ctx->resolvers[i].path;
        if (!sample->verified || elapsed(now, sample->last_rx) > SLIPSTREAM_RESOLVER_SAMPLE_STALE_US) continue;
        if (count == SLIPSTREAM_MAX_RESOLVER_PATHS) continue;
        live = i;
        if (adaptive) {
            path->app_path_ctx = &sample->share;
            if (!path->path_is_standby) {
                peak_up = MAX(peak_up, sample->up_rate);
                peak_down = MAX(peak_down, sample->down_rate);
            }
        }
        uint64_t score = sample->rtt + sample->loss_permille * SLIPSTREAM_RESOLVER_LOSS_SCORE_US_PER_PERMILLE;
        if (!path->nb_retransmit && sample->bad_windows < SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS)
            fastest = MIN(fastest, sample->rtt);
        /* Keep a reduced pool stable. Reconsider a reserve when a selected
         * route is impaired, not on every minor change of its loss score. */
        if (wanted && sample->share.role == SS_RESERVE) score += 500000;
        size_t rank = count++;
        while (rank > 0 && scores[rank-1] > score) {
            ranked[rank] = ranked[rank-1];
            scores[rank] = scores[rank-1];
            --rank;
        }
        ranked[rank] = i;
        scores[rank] = score;
        if (i == ctx->active_resolver_index) active_score = score;
        if (sample->bad_windows < SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS && score < best_score) {
            best = i;
            best_score = score;
        }
    }
    if (best == SIZE_MAX && active_score == UINT64_MAX) best = live;
    size_t old = ctx->active_resolver_index;
    resolver_path_t* active = &ctx->resolvers[old].path;
    bool impaired = active_score == UINT64_MAX || active->bad_windows >= SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS;
    if (adaptive && fastest != UINT64_MAX && active->rtt > MAX(2 * fastest, fastest + 50000)) impaired = true;
    if (best != SIZE_MAX && best != old && (impaired || (now >= ctx->next_selection &&
        best_score + SLIPSTREAM_RESOLVER_SWITCH_SCORE_MARGIN_US < active_score))) {
        ctx->active_resolver_index = best;
        ctx->next_selection = now + ctx->resolver_reselection_interval_us;
    }
    /* Standby paths can go stale during idle. They still occupy QUIC slots,
     * so fill_paths() alone cannot reopen them. Revalidate only as many as
     * current demand requires. Keep the primary and all fresh paths intact. */
    if (adaptive && count && count < cap && cnx->is_multipath_enabled) {
        size_t needed = cap - count;
        for (int pi = 0; pi < cnx->nb_paths && needed; ++pi) {
            picoquic_path_t* path = cnx->path[pi];
            if (!path->path_is_standby || path->path_is_demoted || path->challenge_failed ||
                !path->p_remote_cnxid || path->unique_path_id == ctx->resolvers[ctx->active_resolver_index].path.id) continue;
            if (!path->challenge_verified) {
                needed--;
                continue;
            }
            size_t i = slipstream_client_find_resolver_by_path_id(ctx, cnx, path->unique_path_id);
            if (i == SIZE_MAX) continue;
            resolver_path_t* sample = &ctx->resolvers[i].path;
            if (elapsed(now, sample->last_rx) <= SLIPSTREAM_RESOLVER_SAMPLE_STALE_US) continue;
            picoquic_set_path_challenge(cnx, pi, now);
            picoquic_reinsert_by_wake_time(cnx->quic, cnx, now);
            needed--;
        }
    }
    /* Keep working peers warm, but do not stripe short requests across
     * very different RTTs. Hysteresis avoids repeatedly demoting peers. */
    /* Reserve a place for the selected primary even when scores tie. */
    size_t available = 0;
    size_t secondary_slots = cap - 1;
    bool active_rank[SLIPSTREAM_MAX_RESOLVER_PATHS] = {0};
    /* Prefer healthy peers, but a shared lossy network must not turn every
     * non-primary path into a standby. Fill spare slots with the best of the
     * remaining paths and let their measured share limit their traffic.
     * Index by rank: resolver indices can exceed the active path array. */
    for (size_t rank = 0; rank < count; ++rank) {
        resolver_path_t* sample = &ctx->resolvers[ranked[rank]].path;
        if (adaptive && fastest != UINT64_MAX) {
            uint64_t threshold = sample->slow ? MAX(fastest * 3 / 2, fastest + 30000) :
                MAX(fastest * 2, fastest + 50000);
            sample->slow = sample->rtt > threshold;
            /* Back off a persistently failing peer, then allow a trial even
             * if no fresh loss data arrived while it was on standby. */
            if (sample->reserve_until && now >= sample->reserve_until) {
                sample->reserve_until = 0;
                sample->bad_windows = 0;
            } else if (count > 3 && !sample->reserve_until && sample->loss_permille >= 600 &&
                       sample->bad_windows >= SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS) {
                sample->reserve_until = now + 3000000;
            }
        }
    }
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t rank = 0; rank < count && secondary_slots > 0; ++rank) {
            size_t i = ranked[rank];
            resolver_path_t* sample = &ctx->resolvers[i].path;
            if (i == ctx->active_resolver_index || active_rank[rank]) continue;
            if (sample->reserve_until > now && fastest != UINT64_MAX && count > 3) continue;
            bool impaired_peer = sample->slow ||
                sample->bad_windows >= SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS;
            if (pass == 0 && impaired_peer) continue;
            if (pass == 1 && !impaired_peer) continue;
            active_rank[rank] = true;
            secondary_slots--;
        }
    }
    bool download = adaptive && ctx->direction == SS_DOWNLOAD && (count == 3 ||
        (count == 2 && slipstream_poll_pair_ok(ctx->resolvers[ranked[0]].path.rtt,
                                               ctx->resolvers[ranked[1]].path.rtt)));
    unsigned interactive_slots = count >= 5 ? 2 : 1;
    for (size_t rank = 0; rank < count; ++rank) {
        size_t i = ranked[rank];
        resolver_path_t* sample = &ctx->resolvers[i].path;
        int pi = picoquic_get_path_id_from_unique(cnx, sample->id);
        if (pi < 0) continue;
        bool primary = i == ctx->active_resolver_index;
        bool standby = !primary && !active_rank[rank];
        if (adaptive) {
            slipstream_share_t* share = &sample->share;
            share->pending = !standby && now < ctx->bulk_until && cap >= 2 && count >= 2 ?
                &ctx->pending_short : NULL;
            bool impaired_peer = sample->slow || sample->bad_windows >= SLIPSTREAM_RESOLVER_ACTIVE_BAD_WINDOWS;
            if (standby) share->role = SS_RESERVE;
            else if (impaired_peer) share->role = SS_SUPPORT;
            else if (interactive_slots) {
                share->role = SS_INTERACTIVE;
                interactive_slots--;
            } else share->role = SS_BULK;
            unsigned up = (ctx->direction & SS_UPLOAD) ? slipstream_weight(sample->up_rate, peak_up) : 100;
            unsigned down = (ctx->direction & SS_DOWNLOAD) ? slipstream_weight(sample->down_rate, peak_down) : 100;
            if (share->role == SS_SUPPORT) {
                up = MAX(25u, up / 2);
                down = MAX(25u, down / 2);
            } else if (share->role == SS_INTERACTIVE && cap > 2 && count > 2) {
                up = MAX(25u, up / 2);
                down = MAX(25u, down * 3 / 4);
            }
            share->weight = (ctx->direction & SS_UPLOAD) ? up : down;
            share->poll_weight = (ctx->direction & SS_DOWNLOAD) ? down : up;
            share->download = !standby && download;
            if (!share->download) share->poll_gap_us = 0;
            if (standby) share->upload_gap_us = 0;
            else if (ctx->direction == SS_UPLOAD)
                share->upload_gap_us = MAX(share->upload_gap_us, pool_gap(&ctx->up_tier));
        }
        if (!standby) available++;
        if (cnx->is_multipath_enabled && cnx->path[pi]->path_is_standby != standby)
            picoquic_set_path_status(cnx, sample->id, standby ?
                picoquic_path_status_standby : picoquic_path_status_available);
    }
    uint64_t silence = elapsed(now, MAX(ctx->last_progress, ctx->demand_since));
    bool stalled = ctx->demand_since && silence >= RESOLVER_STALL_US;
    if (stalled && adaptive && ctx->power_hint == 'L' &&
        elapsed(now, ctx->last_activity) >= RESOLVER_STALL_US && !waiting_for_upload(ctx)) {
        /* Allow two background keepalives, never count empty DNS replies
         * as progress. Active data retains the original six-second limit. */
        stalled = silence >= 16000000;
    }
    if (stalled) {
        fprintf(stderr, "SSTREAM stalled index=%zu\n", ctx->active_resolver_index + 1);
        penalize(&ctx->resolvers[ctx->active_resolver_index], now);
        ctx->reconnect_pending = true;
        return;
    }
    bool report = ctx->tuning || old != ctx->active_resolver_index || count != ctx->verified_count ||
        elapsed(now, ctx->last_status) >= (adaptive && ctx->direction ? 3000000u : 15000000u);
    if (available != ctx->available_count) report = true;
    ctx->available_count = available;
    ctx->verified_count = count;
    if (report) report_status(ctx, now);
}

static uint64_t resolver_tick(picoquic_quic_t* quic, slipstream_client_ctx_t* ctx, uint64_t now) {
    if (ctx->cnx != NULL) {
        if (ctx->cnx->cnx_state >= picoquic_state_disconnecting) ctx->reconnect_pending = true;
        if (!ctx->reconnect_pending) maintain_paths(ctx, now);
        if (ctx->reconnect_pending) {
            for (size_t i = 0; i < SLIPSTREAM_MAX_RESOLVER_PATHS; ++i) {
                if (ctx->attempts[i].cnx != NULL) clear_attempt(&ctx->attempts[i]);
            }
            fprintf(stderr, "SSTREAM restart state=%d local=%llu remote=%llu app=%llu frame=%llu reason=%s\n",
                (int)ctx->cnx->cnx_state, (unsigned long long)ctx->cnx->local_error,
                (unsigned long long)ctx->cnx->remote_error, (unsigned long long)ctx->cnx->remote_application_error,
                (unsigned long long)ctx->cnx->offending_frame_type,
                ctx->cnx->local_error_reason ? ctx->cnx->local_error_reason : "none");
            start_search(ctx, now);
            slipstream_client_set_query_mtu(quic, client_query_payload_budget);
        }
    }
    /* A physical-network change can arrive while there is no live tunnel
     * to run adaptive_hints(). Wake the search without duplicating attempts. */
    if (!ctx->ready && ctx->control && __atomic_exchange_n(&ctx->network_changed, 0, __ATOMIC_RELAXED)) {
        ctx->up_tier = ctx->down_tier = (slipstream_tier_t){0};
        reset_probe_history(ctx);
        ctx->next_launch = now;
        fprintf(stderr, "SSTREAM network recheck searching\n");
    }
    race_resolvers(quic, ctx, now);
    uint64_t deadline = now + 30000000;
    if (ctx->ready) {
        fill_paths(ctx, now);
        /* A PTO resets picoquic's send_mtu to the connection-wide default;
         * an ACK for an older, larger packet can do the same. Keep the
         * resolver-specific cap in force between batches until recovery. */
        for (int pi = 0; pi < ctx->cnx->nb_paths; ++pi) {
            picoquic_path_t* path = ctx->cnx->path[pi];
            const slipstream_share_t* share = path->app_path_ctx;
            if (share && share->query_limit && path->send_mtu > share->query_limit)
                slipstream_client_set_path_mtu(path, share->query_limit);
        }
        deadline = ctx->next_health;
        if (!ctx->energy_saving_multipath && ctx->cnx->is_multipath_enabled)
            deadline = MIN(deadline, ctx->next_probe);
    }
    if (ctx->next_launch > now) deadline = MIN(deadline, ctx->next_launch);
    for (size_t i = 0; i < SLIPSTREAM_MAX_RESOLVER_PATHS; ++i) {
        if (ctx->attempts[i].cnx != NULL) deadline = MIN(deadline, now + 250000);
    }
    return deadline;
}

void slipstream_client_mark_active_pass(slipstream_client_ctx_t* client_ctx) {
    if (!client_ctx->ready || client_ctx->cnx == NULL) {
        return;
    }

    slipstream_client_stream_ctx_t* stream_ctx = client_ctx->first_stream;

    while (stream_ctx != NULL) {
        if (stream_ctx->set_active && stream_ctx->fd != -1) {
            if (stream_ctx->stream_id == -1) {
                stream_ctx->stream_id = picoquic_get_next_local_stream_id(client_ctx->cnx, 0);
                DBG_PRINTF("[%lu:%d] assigned stream id", stream_ctx->stream_id, stream_ctx->fd);
                fprintf(stderr, "Client stream opened: id=%llu fd=%d\n",
                        (unsigned long long)stream_ctx->stream_id, stream_ctx->fd);
            }
            stream_ctx->set_active = 0;
            if (client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE && client_ctx->power_hint == 'L' &&
                elapsed(picoquic_current_time(), client_ctx->last_activity) >= RESOLVER_STALL_US)
                client_ctx->demand_since = picoquic_current_time();
            slipstream_client_note_poll_activity(client_ctx);
            DBG_PRINTF("[%lu:%d] activate: stream", stream_ctx->stream_id, stream_ctx->fd);
            picoquic_mark_active_stream(client_ctx->cnx, stream_ctx->stream_id, 1, stream_ctx);
            slipstream_client_schedule_active_poll(client_ctx, picoquic_current_time());
        }
        stream_ctx = stream_ctx->next_stream;
    }
}

/* The accept thread passes descriptors, never pointers into the stream list. */
static void drain_accepted(slipstream_client_ctx_t* ctx, bool shutdown_pending) {
    pthread_mutex_lock(&ctx->pending_lock);
    for (size_t i = 0; i < ctx->pending_count; i++) {
        int fd = ctx->pending[i];
        slipstream_client_stream_ctx_t* stream = shutdown_pending ? NULL : slipstream_client_create_stream_ctx(ctx, fd);
        if (stream == NULL) close(fd);
        else stream->set_active = 1;
    }
    ctx->pending_count = 0;
    pthread_mutex_unlock(&ctx->pending_lock);
}

/* A slow local TCP consumer must not stall unrelated QUIC streams. Retry
 * only sockets with pending data; no timer is armed for an empty queue. */
static void client_output(slipstream_client_ctx_t* ctx, slipstream_client_stream_ctx_t* stream,
                          uint64_t now, const uint8_t* data, size_t length) {
    uint64_t id = stream->stream_id;
    if ((stream->out.deadline && now >= stream->out.deadline) ||
        flush_tcp(&stream->out, ctx->cnx, id, stream->fd, data, length)) {
        (void)picoquic_stop_sending(ctx->cnx, id, SLIPSTREAM_FILE_CANCEL_ERROR);
        (void)picoquic_reset_stream(ctx->cnx, id, SLIPSTREAM_FILE_CANCEL_ERROR);
        slipstream_client_free_stream_ctx(ctx, stream);
    } else if (stream->out.pending) {
        stream->retry_write = now + 20000;
    } else if (stream->out.fin) {
        (void)picoquic_add_to_stream(ctx->cnx, id, NULL, 0, 1);
        slipstream_client_free_stream_ctx(ctx, stream);
    } else {
        stream->retry_write = 0;
    }
}

static void slipstream_client_apply_stream_priorities(slipstream_client_ctx_t* ctx, uint64_t now);

int slipstream_client_sockloop_callback(picoquic_quic_t* quic, picoquic_packet_loop_cb_enum cb_mode,
                                   void* callback_ctx, void* callback_arg) {
    slipstream_client_ctx_t* client_ctx = callback_ctx;

    switch (cb_mode) {
    case picoquic_packet_loop_after_receive:
        /* In low power mode an ACK/keepalive without stream activity
         * must not start another DNS exchange. Incoming payload and local
         * writes reset last_activity; the scheduled poll remains armed. */
        if (client_ctx->ready && client_ctx->power_hint == 'L' &&
            client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE &&
            elapsed(picoquic_current_time(), client_ctx->last_activity) >= 1000000 &&
            !waiting_for_upload(client_ctx)) {
            *(size_t*)callback_arg = 0;
        }
        break;
    case picoquic_packet_loop_before_select:
        client_ctx->metrics_loop_wakeups++;
        if (should_shutdown) return -1;
        drain_accepted(client_ctx, false);
        uint64_t now = picoquic_current_time();
        uint64_t deadline = resolver_tick(quic, client_ctx, now);
        for (slipstream_client_stream_ctx_t* stream = client_ctx->first_stream; stream;) {
            slipstream_client_stream_ctx_t* next = stream->next_stream;
            if (stream->retry_write) {
                if (stream->retry_write <= now) {
                    client_output(client_ctx, stream, now, NULL, 0);
                    deadline = MIN(deadline, now + 20000);
                } else deadline = MIN(deadline, stream->retry_write);
            }
            stream = next;
        }
        client_ctx->thread_ctx->param->delay_max = (int64_t)MAX(elapsed(deadline, now), 1000);
        slipstream_client_mark_active_pass(client_ctx);
        slipstream_client_apply_stream_priorities(client_ctx, now);
        slipstream_client_schedule_active_poll(client_ctx, picoquic_current_time());

        break;
    case picoquic_packet_loop_wake_up:
        if (callback_ctx == NULL) {
            return 0;
        }

        slipstream_client_mark_active_pass(client_ctx);
        client_ctx->metrics_poll_requests++;
        slipstream_client_schedule_active_poll(client_ctx, picoquic_current_time());

        break;
    default:
        break;
    }

    return 0;
}

/* Never reorder the QUIC output tree from inside a send callback. Apply
 * the desired priority between packet batches, after the current frame. */
static void slipstream_client_apply_stream_priorities(slipstream_client_ctx_t* ctx, uint64_t now) {
    if (ctx->power_profile != SLIPSTREAM_POWER_ADAPTIVE || ctx->cnx == NULL) return;
    for (slipstream_client_stream_ctx_t* stream = ctx->first_stream; stream; stream = stream->next_stream) {
        if (stream->stream_id == UINT64_MAX) continue;
        if (stream->sent && elapsed(now, stream->last_send) > 500000) {
            stream->bulk = false;
            stream->sent = 0;
        }
        uint8_t wanted = stream->bulk ? 4 : 2;
        if (wanted != stream->priority) {
            if (picoquic_set_stream_priority(ctx->cnx, stream->stream_id, wanted) == 0)
                stream->priority = wanted;
        }
    }
}

static void slipstream_client_arm_poller(picoquic_cnx_t* cnx,
                                         slipstream_client_ctx_t* client_ctx,
                                         slipstream_client_stream_ctx_t* stream_ctx) {
    (void)cnx;
    if (!__sync_bool_compare_and_swap(&stream_ctx->poller_active, 0, 1)) {
        return;
    }
    if (client_ctx->pollset == NULL ||
        slipstream_pollset_add(client_ctx->pollset, stream_ctx->fd, stream_ctx) != 0) {
        __sync_lock_release(&stream_ctx->poller_active);
    }
}

static void* slipstream_client_accepter(void* arg) {
    slipstream_client_ctx_t* ctx = arg;
    bool controls = ctx->control;
    while (!should_shutdown) {
        if (controls) {
            struct pollfd fds[2] = {{.fd = ctx->listen_sock, .events = POLLIN}, {.fd = STDIN_FILENO, .events = POLLIN}};
            int ready = poll(fds, 2, -1);
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0 || should_shutdown) break;
            if (fds[1].revents) {
                char commands[32];
                ssize_t count = read(STDIN_FILENO, commands, sizeof(commands));
                if (count <= 0) controls = false;
                for (ssize_t i = 0; i < count; ++i) {
                    char cmd = commands[i];
                    if (cmd == 'N') __atomic_store_n(&ctx->network_changed, 1, __ATOMIC_RELAXED);
                    if (cmd == 'L' || cmd == 'C' || cmd == 'A')
                        __atomic_store_n(&ctx->pending_hint, (unsigned)cmd, __ATOMIC_RELAXED);
                }
                (void)picoquic_wake_up_network_thread(ctx->thread_ctx);
            }
            if (!fds[0].revents) continue;
        }
        int fd = accept(ctx->listen_sock, NULL, NULL);
        if (fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        pthread_mutex_lock(&ctx->pending_lock);
        if (ctx->pending_count < sizeof(ctx->pending) / sizeof(ctx->pending[0]))
            ctx->pending[ctx->pending_count++] = fd;
        else close(fd);
        pthread_mutex_unlock(&ctx->pending_lock);
        (void)picoquic_wake_up_network_thread(ctx->thread_ctx);
    }
    return NULL;
}

int slipstream_client_callback(picoquic_cnx_t* cnx,
                               uint64_t stream_id, uint8_t* bytes, size_t length,
                               picoquic_call_back_event_t fin_or_event, void* callback_ctx, void* v_stream_ctx) {
    int ret = 0;
    slipstream_client_ctx_t* client_ctx = (slipstream_client_ctx_t*)callback_ctx;
    slipstream_client_stream_ctx_t* stream_ctx = (slipstream_client_stream_ctx_t*)v_stream_ctx;

    if (client_ctx == NULL) {
        /* This should never happen, because the callback context for the client is initialized
         * when creating the client connection. */
        return -1;
    }

    if (cnx != client_ctx->cnx) {
        if (fin_or_event != picoquic_callback_ready ||
            !claim_connection(client_ctx, cnx, picoquic_current_time())) return 0;
    }
    switch (fin_or_event) {
    case picoquic_callback_stream_data:
    case picoquic_callback_stream_fin:
        /* Data arrival on stream #x, maybe with fin mark */
        if (stream_ctx == NULL) {
            if ((stream_id & 3) == 3 && length > 0) {
                slipstream_client_process_control_stream(cnx, client_ctx, bytes, length);
            }
            /* This is unexpected, as all contexts were declared when initializing the
             * connection. */
            return 0;
        }

        // printf("[%lu:%d] quic_recv->send %lu bytes\n", stream_id, stream_ctx->fd, length);
        if (length > 0) {
            slipstream_client_note_poll_activity(client_ctx);
            client_ctx->metrics_stream_data_bytes += length;
            record_traffic(client_ctx, length, false);
            client_ctx->last_good = client_ctx->active_resolver_index;
        }
        if (fin_or_event == picoquic_callback_stream_fin) stream_ctx->out.fin = true;
        client_output(client_ctx, stream_ctx, picoquic_current_time(), bytes, length);
        break;
    case picoquic_callback_stop_sending: /* Should not happen, treated as reset */
        /* Mark stream as abandoned, close the file, etc. */
        picoquic_reset_stream(cnx, stream_id, 0);
        /* Fall through */
    case picoquic_callback_stream_reset: /* Server reset stream #x */
        if (stream_ctx == NULL) {
            /* This is unexpected, as all contexts were declared when initializing the
             * connection. */
        }
        else {
            DBG_PRINTF("[%lu:%d] stream reset", stream_id, stream_ctx->fd);
            fprintf(stderr, "Client stream reset: id=%llu fd=%d\n",
                    (unsigned long long)stream_id, stream_ctx->fd);

            slipstream_client_free_stream_ctx(client_ctx, stream_ctx);
            picoquic_reset_stream(cnx, stream_id, SLIPSTREAM_FILE_CANCEL_ERROR);
        }
        break;
    case picoquic_callback_stateless_reset:
    case picoquic_callback_close: /* Received connection close */
    case picoquic_callback_application_close: /* Received application close */
        DBG_PRINTF("%s", "Connection closed, reconnecting");
        fprintf(stderr, "Client QUIC %s received, reconnecting\n",
                slipstream_client_event_name(fin_or_event));
        client_ctx->reconnect_pending = true;
        break;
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
            record_traffic(client_ctx, (size_t)n, true);
            if (client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE) {
                stream_ctx->last_send = client_ctx->last_activity;
                stream_ctx->sent += (size_t)n;
                if (!stream_ctx->bulk && stream_ctx->sent >= 16384) stream_ctx->bulk = true;
            }
        } else if (n == 0) {
            /* TCP write-half closed: still allow the response to arrive. */
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 1, 0);
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, 0);
            slipstream_client_arm_poller(cnx, client_ctx, stream_ctx);
        } else {
            (void)picoquic_provide_stream_data_buffer(bytes, 0, 0, 0);
            (void)picoquic_stop_sending(cnx, stream_id, SLIPSTREAM_FILE_CANCEL_ERROR);
            (void)picoquic_reset_stream(cnx, stream_id, SLIPSTREAM_FILE_CANCEL_ERROR);
            slipstream_client_free_stream_ctx(client_ctx, stream_ctx);
        }
        break;
    }
    case picoquic_callback_ready:
        slipstream_client_send_energy_policy(cnx, client_ctx);
        slipstream_client_schedule_active_poll(client_ctx, picoquic_current_time());
        break;
    case picoquic_callback_path_available:
        client_ctx->next_health = 0;
        break;
    case picoquic_callback_path_deleted:
        for (size_t i = 0; i < client_ctx->server_address_count; ++i) {
            resolver_t* resolver = &client_ctx->resolvers[i];
            if (resolver->path.id != stream_id) continue;
            uint64_t now = picoquic_current_time();
            penalize(resolver, now);
            /* Give a formerly useful peer one early retry. A failed trial
             * still backs off exponentially, just like unknown addresses. */
            if (client_ctx->power_profile == SLIPSTREAM_POWER_ADAPTIVE && resolver->proven &&
                resolver->path.rx_bytes && resolver->backoff == RESOLVER_RETRY_INITIAL_US) {
                resolver->retry_at = now + 5000000;
                resolver->attempted = false;
            }
            resolver->path = (resolver_path_t){ .id = SLIPSTREAM_RESOLVER_PATH_ID_UNKNOWN };
            client_ctx->next_launch = client_ctx->next_probe = client_ctx->next_health = 0;
            break;
        }
        break;
    case picoquic_callback_app_wakeup:
        if (client_ctx->ready && client_ctx->first_stream != NULL) {
            cnx->is_poll_requested = 1;
            client_ctx->metrics_poll_requests++;
            slipstream_client_schedule_active_poll(client_ctx, picoquic_current_time());
        }
        else {
            picoquic_set_app_wake_time(cnx, 0);
        }
        break;
    default:
        /* unexpected -- just ignore. */
        break;
    }

    return ret;
}

static int slipstream_connect(struct sockaddr_storage* server_address,
                                  picoquic_quic_t* quic, picoquic_cnx_t** cnx,
                                  slipstream_client_ctx_t* client_ctx) {
    int ret = 0;
    char const* sni = SLIPSTREAM_SNI;
    uint64_t current_time = picoquic_current_time();

    *cnx = NULL;

    /* Create a client connection */
    *cnx = picoquic_create_cnx(quic, picoquic_null_connection_id, picoquic_null_connection_id,
        (struct sockaddr*)server_address, current_time, 0, sni, SLIPSTREAM_ALPN, 1);
    if (*cnx == NULL) {
        fprintf(stderr, "Could not create connection context\n");
        return -1;
    }

    /* Document connection in client's context */

    /* Set the client callback context */
    picoquic_set_callback(*cnx, slipstream_client_callback, client_ctx);
    picoquic_enable_path_callbacks(*cnx, 1);
    /* Client connection parameters could be set here, before starting the connection. */
    ret = picoquic_start_client_cnx(*cnx);
    if (ret < 0) {
        fprintf(stderr, "Could not activate connection\n");
        discard_connection(*cnx);
        *cnx = NULL;
        return -1;
    }

    if (client_ctx->keep_alive_interval != 0) {
        picoquic_enable_keep_alive(*cnx, client_ctx->keep_alive_interval * 1000);
    } else {
        picoquic_disable_keep_alive(*cnx);
    }

    return ret;
}

/* Android passes only a validated count and a reference rate, never IPs.
 * Consume once, after start_search: reconnects and handoffs drop the hint. */
static void load_tier_hint(slipstream_tier_t* t, const char* text) {
    if (!text || !*text) return;
    char* end;
    unsigned long count = strtoul(text, &end, 10);
    if (*end != ':' || count > SLIPSTREAM_MAX_RESOLVER_PATHS) return;
    unsigned long rate = strtoul(end + 1, &end, 10);
    if (!*end && rate <= 1000000000) slipstream_seed(t, (unsigned)count, rate);
}

int picoquic_slipstream_client(int listen_port, struct st_address_t* server_addresses, size_t server_address_count, const char* domain_name, const char* cc_algo_id, bool gso, const size_t keep_alive_interval, slipstream_power_profile_t power_profile, bool metrics_enabled) {
    /* Start: start the QUIC process */
    int ret = 0;
    uint64_t current_time = 0;

    if (server_address_count == 0) {
        fprintf(stderr, "Client error: at least one resolver address is required\n");
        return -1;
    }

    client_domain_name = strdup(domain_name);
    client_domain_name_len = strlen(domain_name);
    client_legacy_query_payload_budget = slipstream_client_legacy_query_budget(client_domain_name_len);
    client_packed_query_payload_budget = slipstream_client_packed_query_budget(client_domain_name_len);
    if (client_legacy_query_payload_budget == 0 || client_legacy_query_payload_budget > INT_MAX ||
        client_packed_query_payload_budget == 0 || client_packed_query_payload_budget > INT_MAX) {
        fprintf(stderr, "Domain name is too long for slipstream DNS query encoding: %s\n", domain_name);
        free(client_domain_name);
        client_domain_name = NULL;
        client_domain_name_len = 0;
        return -1;
    }
    client_query_payload_budget = client_legacy_query_payload_budget;
    client_query_label_max = SLIPSTREAM_DNS_LEGACY_ENCODED_LABEL_MAX;
    client_packed_queries_allowed = getenv("SLIPSTREAM_DISABLE_PACKED_QUERIES") == NULL;
    int mtu = (int)client_query_payload_budget;

    /* Create config */
    picoquic_quic_config_t config;
    picoquic_config_init(&config);
    config.nb_connections = SLIPSTREAM_MAX_RESOLVER_PATHS;
    // config.log_file = "-";
#ifdef BUILD_LOGLIB
    config.qlog_dir = SLIPSTREAM_QLOG_DIR;
#endif
    config.mtu_max = mtu;
    config.initial_send_mtu_ipv4 = mtu;
    config.initial_send_mtu_ipv6 = mtu;
    config.cnx_id_length = SLIPSTREAM_CONNECTION_ID_LEN;
    config.cc_algo_id = cc_algo_id;
    config.multipath_option = 1;
    config.use_long_log = 0;
    config.do_preemptive_repeat = 1;
    config.disable_port_blocking = 1;
    config.enable_sslkeylog = getenv("SSLKEYLOGFILE") != NULL;
    config.alpn = SLIPSTREAM_ALPN;

    fprintf(stderr,
            "Client starting: listen=0.0.0.0:%d domain=%s resolvers=%zu query-mtu=%d response-mtu=%u cid-len=%d dns-query-payload=%zu packed-query-payload=%zu packed-queries=%s cc=%s gso=%s keepalive=%zu power-profile=%s\n",
            listen_port, domain_name, server_address_count, mtu, client_response_mtu_max,
            SLIPSTREAM_CONNECTION_ID_LEN, client_query_payload_budget, client_packed_query_payload_budget,
            client_packed_queries_allowed ? "on" : "off", cc_algo_id, gso ? "on" : "off",
            keep_alive_interval, slipstream_power_profile_name(power_profile));

    /* Create the QUIC context for the server */
    current_time = picoquic_current_time();
    slipstream_client_ctx_t client_ctx = {0};
    /* Create QUIC context */
    picoquic_quic_t* quic = picoquic_create_and_configure(&config, slipstream_client_callback, &client_ctx, current_time, NULL);
    if (quic == NULL) {
        fprintf(stderr, "Could not create server context\n");
        return -1;
    }
    slipstream_client_advertise_response_mtu(quic);
    quic->default_tp.initial_max_stream_data_bidi_local = STREAM_WINDOW;

    picoquic_set_cookie_mode(quic, 0);
    picoquic_set_default_priority(quic, 2);
#ifdef BUILD_LOGLIB
    picoquic_set_qlog(quic, config.qlog_dir);
    debug_printf_push_stream(stderr);
#endif
    picoquic_set_key_log_file_from_env(quic);
    // picoquic_set_textlog(quic, "-");
    // picoquic_set_log_level(quic, 1);
    // TODO: idle timeout?

    /* Parse the server addresses directly */
    client_ctx.server_addresses = server_addresses;
    client_ctx.server_address_count = server_address_count;
    client_ctx.keep_alive_interval = keep_alive_interval;
    client_ctx.control = power_profile == SLIPSTREAM_POWER_ADAPTIVE && getenv("SSTREAM_CONTROL_STDIN") != NULL;
    client_ctx.pending_hint = client_ctx.power_hint = 'A';
    client_ctx.metrics_enabled = metrics_enabled;
    client_ctx.metrics_started_at = current_time;
    slipstream_client_apply_power_profile(&client_ctx, power_profile);
    client_ctx.last_good = SIZE_MAX;
    client_ctx.resolvers = calloc(server_address_count, sizeof(*client_ctx.resolvers));
    if (client_ctx.resolvers == NULL) {
        picoquic_free(quic);
        return -1;
    }
    for (size_t i = 0; i < server_address_count; i++) {
        client_ctx.resolvers[i].send_mtu = client_query_payload_budget;
    }
    start_search(&client_ctx, current_time);
    if (power_profile == SLIPSTREAM_POWER_ADAPTIVE) {
        /* Only one-based launch indices, ranked by recent stable delivery. */
        const char* hints = getenv("SSTREAM_WARM_PATHS");
        for (unsigned rank = 1; hints && *hints && rank <= 2; ++rank) {
            char* end;
            unsigned long index = strtoul(hints, &end, 10);
            if (!index || index > server_address_count || (*end && *end != ',')) break;
            client_ctx.resolvers[index-1].warm_rank = rank;
            hints = *end ? end + 1 : NULL;
        }
        load_tier_hint(&client_ctx.up_tier, getenv("SSTREAM_UP_HINT"));
        load_tier_hint(&client_ctx.down_tier, getenv("SSTREAM_DOWN_HINT"));
    }

    // Create listening socket
    client_ctx.listen_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (client_ctx.listen_sock < 0) {
        perror("socket() failed");
        exit(EXIT_FAILURE);
    }

    int optval = 1;
    setsockopt(client_ctx.listen_sock, SOL_SOCKET, SO_REUSEADDR, &optval, sizeof(optval));

    struct sockaddr_in listen_addr = {0};
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = getenv("SSTREAM_LOOPBACK_ONLY") ? htonl(INADDR_LOOPBACK) : INADDR_ANY;
    listen_addr.sin_port = htons(listen_port);

    if (bind(client_ctx.listen_sock, (struct sockaddr*)&listen_addr, sizeof(listen_addr)) < 0) {
        perror("bind() failed");
        close(client_ctx.listen_sock);
        exit(EXIT_FAILURE);
    }

    if (listen(client_ctx.listen_sock, 64) < 0) {
        perror("listen() failed");
        close(client_ctx.listen_sock);
        exit(EXIT_FAILURE);
    }

    fprintf(stderr, "Client listening on tcp %s:%d\n", inet_ntoa(listen_addr.sin_addr), listen_port);

    picoquic_packet_loop_param_t param = {0};
    param.local_af = client_ctx.server_addresses[0].server_address.ss_family;

    // For loopback testing, we need to disable hardware GSO since packets on loopback never reach a hardware NIC
    // $ ethtool -K lo tx-udp-segmentation off
    // And ensure that gso is on
    // $ ethtool -k lo | grep generic-segmentation-offload
    // generic-segmentation-offload: on
    param.do_not_use_gso = !gso;

    param.is_client = 1;
    param.decode = client_decode;
    param.encode = client_encode;
    param.delay_max = power_profile == SLIPSTREAM_POWER_LOW_LATENCY ? 1000000 :
        (power_profile == SLIPSTREAM_POWER_BATTERY_SAVING ? 10000000 : 5000000);

    picoquic_network_thread_ctx_t thread_ctx = {0};
    thread_ctx.quic = quic;
    thread_ctx.param = &param;
    thread_ctx.loop_callback = slipstream_client_sockloop_callback;
    thread_ctx.loop_callback_ctx = &client_ctx;

    const slipstream_pollset_ops_t pollset_ops = {
        .retain = slipstream_client_pollset_retain,
        .release = slipstream_client_pollset_release,
        .ready = slipstream_client_pollset_ready,
    };
    client_ctx.pollset = slipstream_pollset_create(&pollset_ops, &client_ctx);
    if (client_ctx.pollset == NULL) {
        fprintf(stderr, "Could not create shared TCP pollset\n");
        close(client_ctx.listen_sock);
        picoquic_free(quic);
        return -1;
    }

    /* Open the wake up pipe or event */
    picoquic_open_network_wake_up(&thread_ctx, &ret);

    client_ctx.thread_ctx = &thread_ctx;

    pthread_mutex_init(&client_ctx.pending_lock, NULL);
    pthread_t thread;
    if (pthread_create(&thread, NULL, slipstream_client_accepter, &client_ctx) != 0) {
        fprintf(stderr, "Could not start TCP accept thread\n");
        return -1;
    }

    signal(SIGTERM, client_sighandler);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
    // picoquic_packet_loop_v3(&thread_ctx);
    slipstream_packet_loop(&thread_ctx);
    ret = thread_ctx.return_code;
    slipstream_client_report_metrics(&client_ctx);
    should_shutdown = 1;
    shutdown(client_ctx.listen_sock, SHUT_RDWR);
    pthread_join(thread, NULL);
    close(client_ctx.listen_sock);
    drain_accepted(&client_ctx, true);
    pthread_mutex_destroy(&client_ctx.pending_lock);
    while (client_ctx.first_stream != NULL) slipstream_client_free_stream_ctx(&client_ctx, client_ctx.first_stream);
    slipstream_pollset_destroy(client_ctx.pollset);
    picoquic_free(quic);
    free(client_ctx.resolvers);
    free(client_domain_name);
    client_domain_name = NULL;
    return ret;
}
