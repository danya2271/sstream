#include "slipstream_utils.h"

#include <stdbool.h>
#include <string.h>

int slipstream_create_detached_thread(pthread_t* thread,
                                      void* (*start_routine)(void*),
                                      void* arg, size_t stack_size) {
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        int ret = pthread_create(thread, NULL, start_routine, arg);
        if (ret == 0) {
            (void)pthread_detach(*thread);
        }
        return ret;
    }

    bool detached_in_attr = pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED) == 0;
    if (stack_size >= PTHREAD_STACK_MIN) {
        /* Unsupported sizes fall back to the platform default. */
        (void)pthread_attr_setstacksize(&attr, stack_size);
    }

    int ret = pthread_create(thread, &attr, start_routine, arg);
    pthread_attr_destroy(&attr);
    if (ret == 0 && !detached_in_attr) {
        (void)pthread_detach(*thread);
    }
    return ret;
}

// Function to create a dummy sockaddr_storage with hardcoded IPv4 and port
void sockaddr_dummy(struct sockaddr_storage *addr_storage) {
    // Clear the entire sockaddr_storage to avoid residual data
    memset(addr_storage, 0, sizeof(struct sockaddr_storage));

    // Cast sockaddr_storage to sockaddr_in for IPv4
    struct sockaddr_in *addr4 = (struct sockaddr_in *)addr_storage;

    // Set address family to AF_INET (IPv4)
    addr4->sin_family = AF_INET;

    // Use a hardcoded IPv4 address: 192.0.2.1 (TEST-NET-1 for testing)
    inet_pton(AF_INET, "192.0.2.1", &addr4->sin_addr);

    // Set a hardcoded port: 12345
    addr4->sin_port = htons(12345);

#ifdef __APPLE__ // For BSD systems, set sin_len
    addr4->sin_len = sizeof(struct sockaddr_in);
#endif
}
