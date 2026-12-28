#include "slipstream_sockloop.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifndef __USE_XOPEN2K
#define __USE_XOPEN2K
#endif
#ifndef __USE_POSIX
#define __USE_POSIX
#endif
#include <netdb.h>

#ifndef __APPLE__
#ifdef __LINUX__
#include <linux/prctl.h>  /* Definition of PR_* constants */
#else
#endif
#endif

#include <pthread.h>

extern volatile sig_atomic_t should_shutdown;

#ifndef SOCKET_TYPE
#define SOCKET_TYPE int
#endif
#ifndef INVALID_SOCKET
#define INVALID_SOCKET -1
#endif
#ifndef SOCKET_CLOSE
#define SOCKET_CLOSE(x) close(x)
#endif
#ifndef WSA_LAST_ERROR
#define WSA_LAST_ERROR(x) ((long)(x))
#endif

#include "picosocks.h"
#include "picoquic.h"
#include "picoquic_internal.h"
#include "picoquic_packet_loop.h"
#include "slipstream_slot.h"

# if defined(UDP_SEGMENT)
static int udp_gso_available = 1;
#else
static int udp_gso_available = 0;
#endif

static int slipstream_is_transient_send_error(int sock_err) {
    switch (sock_err) {
    case EINTR:
    case EAGAIN:
#if EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
    case ENOBUFS:
    case ECONNREFUSED:
    case EHOSTUNREACH:
    case ENETUNREACH:
        return 1;
    default:
        return 0;
    }
}

static void slipstream_reset_slot(slot_t* slot) {
    /* dns_decode() initializes every object it exposes. Avoid clearing its
     * arena on every packet; only reset state consumed by this loop. */
    slot->error = RCODE_OKAY;
    slot->dns_nodata = false;
    slot->peer_addr.ss_family = 0;
    slot->local_addr.ss_family = 0;
    slot->cnx = NULL;
    slot->unique_path_id = UINT64_MAX;
    slot->response_payload_limit = 0;
}

int slipstream_packet_loop_(picoquic_network_thread_ctx_t* thread_ctx, picoquic_socket_ctx_t* s_ctx,
        slipstream_reply_limit_fn limit) {
    picoquic_quic_t* quic = thread_ctx->quic;
    picoquic_packet_loop_param_t* param = thread_ctx->param;
    const picoquic_packet_loop_cb_fn loop_callback = thread_ctx->loop_callback;
    void* loop_callback_ctx = thread_ctx->loop_callback_ctx;
    slot_t slots[PICOQUIC_PACKET_LOOP_RECV_MAX] = {0};
    dns_packet_t packet_scratch_words[
        (PICOQUIC_MAX_PACKET_SIZE + sizeof(dns_packet_t) - 1) / sizeof(dns_packet_t)];
    uint8_t* packet_scratch = (uint8_t*)packet_scratch_words;

    size_t send_buffer_size = param->socket_buffer_size;
    size_t send_msg_size = 0;
    size_t* send_msg_ptr = NULL;
    if (udp_gso_available && !param->do_not_use_gso) {
        send_buffer_size = 0xFFFF;
        send_msg_ptr = &send_msg_size;
    }
    if (send_buffer_size == 0) {
        send_buffer_size = PICOQUIC_MAX_PACKET_SIZE;
    }

    size_t buffer_size;
    if (param->is_client) {
        buffer_size = PICOQUIC_MAX_PACKET_SIZE;
    } else {
        buffer_size = MAX_DNS_QUERY_SIZE;
    }

    while (!thread_ctx->thread_should_close) {
        if (loop_callback) {
            int ret = loop_callback(quic, picoquic_packet_loop_before_select, loop_callback_ctx, s_ctx);
            if (ret < 0) {
                break;
            }
        }

        size_t nb_slots_written = 0;
        size_t nb_packet_received = 0;
        while (nb_slots_written < PICOQUIC_PACKET_LOOP_RECV_MAX) {
            int64_t delta_t = 0;

            /* The server callback already waited for both upstream and DNS. */

            if (param->is_client && nb_slots_written == 0) {
                const uint64_t current_time = picoquic_current_time();
                const int64_t delay_max = param->delay_max == 0 ? 10000000 : param->delay_max;
                delta_t = picoquic_get_next_wake_delay(quic, current_time, delay_max);
            }

            struct sockaddr_storage peer_addr;
            struct sockaddr_storage local_addr;
            int if_index_to = 0;
            uint8_t received_ecn;
            uint8_t buffer[buffer_size];
            int is_wake_up_event;
            int socket_rank = -1;
            int bytes_recv = picoquic_packet_loop_select(s_ctx, 1, &peer_addr, &local_addr, &if_index_to, &received_ecn,
                buffer, buffer_size, delta_t, &is_wake_up_event, thread_ctx, &socket_rank);
            if (bytes_recv < 0) {
                if (errno == EINTR) {
                    if (should_shutdown) {
                        return 0;
                    }
                    continue;
                }
                /* The interrupt error is expected if the loop is closing. */
                return thread_ctx->thread_should_close ? PICOQUIC_NO_ERROR_TERMINATE_PACKET_LOOP : -1;
            }

            if (bytes_recv == 0 && is_wake_up_event) {
                const int ret = loop_callback(quic, picoquic_packet_loop_wake_up, loop_callback_ctx, NULL);
                if (ret < 0) {
                    return ret;
                }
            }
            if (bytes_recv == 0) {
                break;
            }

            slot_t* slot = &slots[nb_slots_written];
            assert(slot != NULL);
            slipstream_reset_slot(slot);
            nb_slots_written++;

            unsigned char* decoded = packet_scratch;
            bytes_recv = param->decode(slot, thread_ctx->loop_callback_ctx, &decoded,
                (const unsigned char*)buffer, bytes_recv, &peer_addr, &local_addr);
            if (bytes_recv < 0) {
                DBG_PRINTF("decode() failed with error %d\n", bytes_recv);
                return bytes_recv;
            }

            if (bytes_recv == 0) {
                if (!param->is_client && !slot->dns_nodata &&
                    (slot->error == RCODE_OKAY || slot->error == RCODE_FORMAT_ERROR)) {
                    nb_slots_written--;
                }
                continue;
            }

            /* Submit the packet to the server */
            uint64_t current_time = picoquic_current_time();
            picoquic_cnx_t* last_cnx = NULL;
            int last_path_id = -1;
            int ret = picoquic_incoming_packet_ex(quic, decoded,
                (size_t)bytes_recv, (struct sockaddr*)&peer_addr,
                (struct sockaddr*)&local_addr, if_index_to, received_ecn,
                &last_cnx, &last_path_id, current_time);
            if (ret < 0) {
                return ret;
            }
            if (last_cnx == NULL) {
                DBG_PRINTF("last_cnx null in recv", NULL);
                continue;
            }
            /* Both ends advance MAX_STREAM_DATA only after TCP accepts
             * bytes, not just because QUIC decoded another frame. */
            last_cnx->max_stream_data_needed = 0;
            slot->cnx = last_cnx;
            if (last_path_id >= 0 && last_path_id < last_cnx->nb_paths) {
                slot->unique_path_id = last_cnx->path[last_path_id]->unique_path_id;
            }
            nb_packet_received++;

            if (!param->is_client) {
                last_cnx->no_ack_delay = 1;
                if (last_cnx->local_error && last_cnx->cnx_state == picoquic_state_disconnecting)
                    fprintf(stderr, "Server QUIC error=%llu frame=%llu reason=%s\n",
                        (unsigned long long)last_cnx->local_error, (unsigned long long)last_cnx->offending_frame_type,
                        last_cnx->local_error_reason ? last_cnx->local_error_reason : "none");
            }
        }

        if (!param->is_client && nb_packet_received && loop_callback &&
            loop_callback(quic, picoquic_packet_loop_after_receive, loop_callback_ctx, s_ctx) < 0) return -1;
        const uint64_t loop_time = picoquic_current_time();
        size_t nb_slots_read = 0;
        const size_t max_slots = param->is_client ? PICOQUIC_PACKET_LOOP_SEND_MAX : nb_slots_written;
        while (nb_slots_read < max_slots) {
            uint8_t send_buffer[send_buffer_size];
            slot_t* slot = &slots[nb_slots_read];
            assert(slot != NULL);
            nb_slots_read++;

            size_t send_length = 0;
            struct sockaddr_storage peer_addr = {0};
            struct sockaddr_storage local_addr = {0};
            int if_index = param->dest_if;
            if (slot->error == RCODE_OKAY && !slot->dns_nodata) {
                picoquic_connection_id_t log_cid;
                int ret = 0;
                if (!param->is_client && slot->cnx) {
                    size_t response_buffer_size = send_buffer_size;
                    if (slot->response_payload_limit != 0 &&
                        slot->response_payload_limit < response_buffer_size) {
                        response_buffer_size = slot->response_payload_limit;
                    }
                    /* The sender compacts path[] before using the requested index.
                     * Do that maintenance first, then resolve the stable id for
                     * THIS reply (other slots can refer to the same connection). */
                    picoquic_cnx_t* cnx = slot->cnx;
                    if (cnx->path_demotion_needed) {
                        uint64_t wake = UINT64_MAX;
                        picoquic_delete_abandoned_paths(cnx, loop_time, &wake);
                    }
                    if (cnx->nb_paths == 0) {
                        picoquic_connection_disconnect(cnx);
                        continue;
                    }
                    int path = -1;
                    if (slot->unique_path_id != UINT64_MAX) {
                        path = picoquic_get_path_id_from_unique(cnx, slot->unique_path_id);
                        if (path < 0 || cnx->path[path]->path_is_demoted ||
                            cnx->path[path]->p_remote_cnxid == NULL) continue;
                    }
                    if (limit) {
                        size_t cap = limit(cnx, path, loop_time, response_buffer_size);
                        if (cap < response_buffer_size) response_buffer_size = cap;
                    }
                    ret = picoquic_prepare_packet_ex(cnx, path, loop_time,
                        send_buffer, response_buffer_size, &send_length,
                        &peer_addr, &local_addr, &if_index, send_msg_ptr);
                }
                else if (param->is_client) {
                    ret = picoquic_prepare_next_packet_ex(quic, loop_time,
                        send_buffer, send_buffer_size, &send_length,
                        &peer_addr, &local_addr, &if_index, &log_cid, NULL,
                        send_msg_ptr);
                }
                if (ret < 0) {
                    return -1;
                }
                if (param->is_client && send_length == 0) {
                    break;
                }
            }

            if (param->is_client && peer_addr.ss_family == 0 && slot->peer_addr.ss_family == 0) {
                continue;
            }

            int sock_err = 0;
            int bytes_sent;
            unsigned char* encoded = packet_scratch;
            size_t segment_len = send_msg_size == 0 ? send_length : send_msg_size;
            ssize_t encoded_len = param->encode(slot, loop_callback_ctx, &encoded,
                (const unsigned char*)send_buffer, send_length, &segment_len, &peer_addr, &local_addr);
            if (encoded_len <= 0) {
                DBG_PRINTF("Encoding fails, ret=%d\n", encoded_len);
                continue;
            }

            if (encoded_len < segment_len) {
                DBG_PRINTF("Encoded len shorter than original: %d < %d", encoded_len, segment_len);
                return -1;
            }

            if (send_msg_size > 0) {
                send_msg_size = segment_len; // new size after encoding
            }

            const SOCKET_TYPE send_socket = s_ctx->fd;
            bytes_sent = picoquic_sendmsg(send_socket,
                (struct sockaddr*)&peer_addr, (struct sockaddr*)&local_addr, param->dest_if,
                (const char*)encoded, (int)encoded_len, (int)send_msg_size, &sock_err);
            if (encoded != packet_scratch) {
                free(encoded);
            }
            if (bytes_sent == 0) {
                DBG_PRINTF("BYTES_SENT == 0 %d\n", bytes_sent);
                continue;
            }
            if (bytes_sent < 0) {
                if (slipstream_is_transient_send_error(sock_err == 0 ? errno : sock_err)) {
                    continue;
                }
                return bytes_sent;
            }

        }

        if (!param->is_client || nb_packet_received == 0) {
            continue;
        }

        /* QUIC has already sent any due control or data frames above. Let
         * the client suppress only the optional immediate follow-up polls. */
        if (loop_callback && loop_callback(quic, picoquic_packet_loop_after_receive,
                loop_callback_ctx, &nb_packet_received) < 0) return -1;
        if (nb_packet_received == 0) continue;

        nb_slots_read = 0;
        while (nb_slots_read < nb_slots_written) {
            uint8_t send_buffer[send_buffer_size];
            slot_t* slot = &slots[nb_slots_read];
            assert(slot != NULL);
            nb_slots_read++;
            if (slot->cnx == NULL) {
                continue; // in case the slot written was a bogus message
            }

            slot->cnx->is_poll_requested = 1;

            size_t send_length = 0;
            struct sockaddr_storage peer_addr = {0};
            struct sockaddr_storage local_addr = {0};
            int if_index = param->dest_if;
            int ret = picoquic_prepare_packet_ex(slot->cnx, -1, loop_time,
                send_buffer, send_buffer_size, &send_length,
                &peer_addr, &local_addr, &if_index, send_msg_ptr);
            if (ret < 0) {
                return -1;
            }
            if (param->is_client && send_length == 0) {
                break;
            }
            /* A data/ACK frame can take priority over the requested poll.
             * It has already been accounted as sent by QUIC. Send it too;
             * discarding it here causes phantom loss under upload load. */
            slot->cnx->is_poll_requested = 0;

            int sock_err = 0;
            int bytes_sent;
            unsigned char* encoded = packet_scratch;
            size_t segment_len = send_msg_size == 0 ? send_length : send_msg_size;
            ssize_t encoded_len = param->encode(slot, loop_callback_ctx, &encoded,
                (const unsigned char*)send_buffer, send_length, &segment_len, &peer_addr, &local_addr);
            if (encoded_len <= 0) {
                DBG_PRINTF("Encoding fails, ret=%d\n", encoded_len);
                continue;
            }

            if (encoded_len < segment_len) {
                DBG_PRINTF("Encoded len shorter than original: %d < %d", encoded_len, segment_len);
                return -1;
            }

            if (send_msg_size > 0) {
                send_msg_size = segment_len; // new size after encoding
            }

            const SOCKET_TYPE send_socket = s_ctx->fd;
            bytes_sent = picoquic_sendmsg(send_socket,
                (struct sockaddr*)&peer_addr, (struct sockaddr*)&local_addr, if_index,
                (const char*)encoded, (int)encoded_len, (int)send_msg_size, &sock_err);
            if (encoded != packet_scratch) {
                free(encoded);
            }
            if (bytes_sent == 0) {
                DBG_PRINTF("BYTES_SENT == 0 %d\n", bytes_sent);
                continue;
            }
            if (bytes_sent < 0) {
                if (slipstream_is_transient_send_error(sock_err == 0 ? errno : sock_err)) {
                    continue;
                }
                return bytes_sent;
            }

        }

    }

    return thread_ctx->return_code;
}

void* slipstream_packet_loop(picoquic_network_thread_ctx_t* thread_ctx) {
    return slipstream_packet_loop_bound(thread_ctx, NULL, NULL);
}

void* slipstream_packet_loop_bound(picoquic_network_thread_ctx_t* thread_ctx, const struct sockaddr_in* local,
        slipstream_reply_limit_fn limit) {
    const picoquic_packet_loop_param_t* param = thread_ctx->param;
    if (!param->do_not_use_gso && param->encode != NULL && !param->is_client) {
        DBG_FATAL_PRINTF("%s", "GSO disabled because encoding is enabled and server mode");
    }

    picoquic_socket_ctx_t s_ctx = {0};
    if (local != NULL) {
        // The default picoquic server helper always binds INADDR_ANY. Its
        // unbound UDP helper sets up the same PKTINFO, ECN and PMTUD options.
        s_ctx.af = AF_INET;
        s_ctx.port = ntohs(local->sin_port);
        s_ctx.fd = picoquic_open_client_socket(AF_INET);
        if (s_ctx.fd == INVALID_SOCKET || bind(s_ctx.fd, (const struct sockaddr*)local, sizeof(*local)) != 0) {
            perror("Cannot bind DNS IPv4 socket");
            picoquic_packet_loop_close_socket(&s_ctx);
            thread_ctx->return_code = PICOQUIC_ERROR_UNEXPECTED_ERROR;
            return NULL;
        }
    } else if (picoquic_packet_loop_open_sockets(param->local_port,
        param->local_af, param->socket_buffer_size,
        0, param->do_not_use_gso, &s_ctx) <= 0) {
        thread_ctx->return_code = PICOQUIC_ERROR_UNEXPECTED_ERROR;
        return NULL;
    }

    /* Absorb short bursts from several paths without changing QUIC MTU. */
    const int receive_buffer = param->is_client ? 512 * 1024 : 2 * 1024 * 1024;
    (void)setsockopt(s_ctx.fd, SOL_SOCKET, SO_RCVBUF, &receive_buffer, sizeof(receive_buffer));
    thread_ctx->thread_is_ready = 1;
    thread_ctx->return_code = slipstream_packet_loop_(thread_ctx, &s_ctx, limit);
    thread_ctx->thread_is_ready = 0;

    /* Close the sockets */
    picoquic_packet_loop_close_socket(&s_ctx);

    if (thread_ctx->is_threaded) {
        pthread_exit((void*)&thread_ctx->return_code);
    }
    return (NULL);
}
