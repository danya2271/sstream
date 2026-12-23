#ifndef SLIPSTREAM_SOCKLOOP_H
#define SLIPSTREAM_SOCKLOOP_H

#include "picoquic_packet_loop.h"

struct sockaddr_in;
void* slipstream_packet_loop_bound(picoquic_network_thread_ctx_t* thread_ctx, const struct sockaddr_in* local);
void* slipstream_packet_loop(picoquic_network_thread_ctx_t* thread_ctx);

#endif //SLIPSTREAM_SOCKLOOP_H