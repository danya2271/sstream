#ifndef SLIPSTREAM_SOCKLOOP_H
#define SLIPSTREAM_SOCKLOOP_H

#include "picoquic_packet_loop.h"

struct sockaddr_in;
typedef size_t (*slipstream_reply_limit_fn)(picoquic_cnx_t*, int, uint64_t, size_t);
void* slipstream_packet_loop_bound(picoquic_network_thread_ctx_t* thread_ctx, const struct sockaddr_in* local,
        slipstream_reply_limit_fn limit);
void* slipstream_packet_loop(picoquic_network_thread_ctx_t* thread_ctx);

#endif //SLIPSTREAM_SOCKLOOP_H
