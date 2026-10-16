#ifndef SLIPSTREAM_POLLSET_H
#define SLIPSTREAM_POLLSET_H

typedef struct st_slipstream_pollset_t slipstream_pollset_t;

typedef struct st_slipstream_pollset_ops_t {
    void (*retain)(void* item);
    void (*release)(void* item);
    void (*ready)(void* callback_ctx, void* item);
} slipstream_pollset_ops_t;

slipstream_pollset_t* slipstream_pollset_create(const slipstream_pollset_ops_t* ops,
                                                void* callback_ctx);
int slipstream_pollset_add(slipstream_pollset_t* pollset, int fd, void* item);
void slipstream_pollset_remove(slipstream_pollset_t* pollset, void* item);
void slipstream_pollset_destroy(slipstream_pollset_t* pollset);

#endif
