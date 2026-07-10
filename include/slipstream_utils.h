#ifndef SLIPSTREAM_UTILS_H
#define SLIPSTREAM_UTILS_H

#include <pthread.h>

#include "picoquic.h"

#define SLIPSTREAM_THREAD_STACK_SMALL (256u * 1024u)
#define SLIPSTREAM_THREAD_STACK_IO (384u * 1024u)

void sockaddr_dummy(struct sockaddr_storage *addr_storage);

int slipstream_create_detached_thread(pthread_t* thread,
                                      void* (*start_routine)(void*),
                                      void* arg, size_t stack_size);

#endif //SLIPSTREAM_UTILS_H
