#include "slipstream_pollset.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>

typedef struct st_slipstream_pollset_entry_t {
    struct st_slipstream_pollset_entry_t* next;
    uint64_t token;
    int fd;
    void* item;
} slipstream_pollset_entry_t;

struct st_slipstream_pollset_t {
    pthread_mutex_t mutex;
    pthread_t thread;
    int wake_pipe[2];
    bool stopping;
    uint64_t next_token;
    slipstream_pollset_entry_t* entries;
    slipstream_pollset_ops_t ops;
    void* callback_ctx;
};

static void slipstream_pollset_wake(slipstream_pollset_t* pollset) {
    const uint8_t byte = 1;
    ssize_t ret;
    do {
        ret = write(pollset->wake_pipe[1], &byte, sizeof(byte));
    } while (ret < 0 && errno == EINTR);
}

static void slipstream_pollset_drain_wake_pipe(int fd) {
    uint8_t bytes[64];
    while (read(fd, bytes, sizeof(bytes)) > 0) {
    }
}

static size_t slipstream_pollset_count_locked(const slipstream_pollset_t* pollset) {
    size_t count = 0;
    for (const slipstream_pollset_entry_t* entry = pollset->entries;
         entry != NULL; entry = entry->next) {
        count++;
    }
    return count;
}

static slipstream_pollset_entry_t* slipstream_pollset_take_token_locked(
    slipstream_pollset_t* pollset, uint64_t token) {
    slipstream_pollset_entry_t** link = &pollset->entries;
    while (*link != NULL) {
        if ((*link)->token == token) {
            slipstream_pollset_entry_t* entry = *link;
            *link = entry->next;
            entry->next = NULL;
            return entry;
        }
        link = &(*link)->next;
    }
    return NULL;
}

static void* slipstream_pollset_thread(void* arg) {
    slipstream_pollset_t* pollset = arg;
    for (;;) {
        pthread_mutex_lock(&pollset->mutex);
        if (pollset->stopping) {
            pthread_mutex_unlock(&pollset->mutex);
            break;
        }

        const size_t count = slipstream_pollset_count_locked(pollset);
        struct pollfd* fds = calloc(count + 1, sizeof(*fds));
        uint64_t* tokens = count == 0 ? NULL : calloc(count, sizeof(*tokens));
        void** items = count == 0 ? NULL : calloc(count, sizeof(*items));
        if (fds == NULL || (count != 0 && (tokens == NULL || items == NULL))) {
            free(fds);
            free(tokens);
            free(items);
            pthread_mutex_unlock(&pollset->mutex);
            struct pollfd wake_fd = {.fd = pollset->wake_pipe[0], .events = POLLIN};
            (void)poll(&wake_fd, 1, 100);
            slipstream_pollset_drain_wake_pipe(pollset->wake_pipe[0]);
            continue;
        }

        fds[0].fd = pollset->wake_pipe[0];
        fds[0].events = POLLIN;
        size_t index = 0;
        for (slipstream_pollset_entry_t* entry = pollset->entries;
             entry != NULL; entry = entry->next) {
            fds[index + 1].fd = entry->fd;
            fds[index + 1].events = POLLIN | POLLERR | POLLHUP;
            tokens[index] = entry->token;
            items[index] = entry->item;
            pollset->ops.retain(items[index]);
            index++;
        }
        pthread_mutex_unlock(&pollset->mutex);

        const int poll_ret = poll(fds, count + 1, -1);
        if (poll_ret > 0 && fds[0].revents != 0) {
            slipstream_pollset_drain_wake_pipe(pollset->wake_pipe[0]);
        }

        if (poll_ret > 0) {
            for (size_t i = 0; i < count; i++) {
                if (fds[i + 1].revents == 0) {
                    continue;
                }

                pthread_mutex_lock(&pollset->mutex);
                slipstream_pollset_entry_t* entry =
                    slipstream_pollset_take_token_locked(pollset, tokens[i]);
                const bool stopping = pollset->stopping;
                pthread_mutex_unlock(&pollset->mutex);
                if (entry != NULL) {
                    if (!stopping) {
                        pollset->ops.ready(pollset->callback_ctx, items[i]);
                    }
                    pollset->ops.release(entry->item);
                    free(entry);
                }
            }
        }

        for (size_t i = 0; i < count; i++) {
            pollset->ops.release(items[i]);
        }

        if (poll_ret < 0 && errno != EINTR) {
            struct pollfd wake_fd = {.fd = pollset->wake_pipe[0], .events = POLLIN};
            (void)poll(&wake_fd, 1, 100);
            slipstream_pollset_drain_wake_pipe(pollset->wake_pipe[0]);
        }
        free(tokens);
        free(items);
        free(fds);
    }
    return NULL;
}

slipstream_pollset_t* slipstream_pollset_create(const slipstream_pollset_ops_t* ops,
                                                void* callback_ctx) {
    if (ops == NULL || ops->retain == NULL || ops->release == NULL || ops->ready == NULL) {
        return NULL;
    }

    slipstream_pollset_t* pollset = calloc(1, sizeof(*pollset));
    if (pollset == NULL) {
        return NULL;
    }
    pollset->wake_pipe[0] = -1;
    pollset->wake_pipe[1] = -1;
    pollset->ops = *ops;
    pollset->callback_ctx = callback_ctx;
    if (pthread_mutex_init(&pollset->mutex, NULL) != 0) {
        free(pollset);
        return NULL;
    }
    if (pipe(pollset->wake_pipe) != 0) {
        if (pollset->wake_pipe[0] >= 0) close(pollset->wake_pipe[0]);
        if (pollset->wake_pipe[1] >= 0) close(pollset->wake_pipe[1]);
        pthread_mutex_destroy(&pollset->mutex);
        free(pollset);
        return NULL;
    }
    for (size_t i = 0; i < 2; i++) {
        const int flags = fcntl(pollset->wake_pipe[i], F_GETFL, 0);
        if (flags < 0 || fcntl(pollset->wake_pipe[i], F_SETFL, flags | O_NONBLOCK) < 0) {
            close(pollset->wake_pipe[0]);
            close(pollset->wake_pipe[1]);
            pthread_mutex_destroy(&pollset->mutex);
            free(pollset);
            return NULL;
        }
    }
    if (pthread_create(&pollset->thread, NULL, slipstream_pollset_thread, pollset) != 0) {
        close(pollset->wake_pipe[0]);
        close(pollset->wake_pipe[1]);
        pthread_mutex_destroy(&pollset->mutex);
        free(pollset);
        return NULL;
    }
    return pollset;
}

int slipstream_pollset_add(slipstream_pollset_t* pollset, int fd, void* item) {
    if (pollset == NULL || fd < 0 || item == NULL) {
        return -1;
    }
    slipstream_pollset_entry_t* entry = malloc(sizeof(*entry));
    if (entry == NULL) {
        return -1;
    }

    pthread_mutex_lock(&pollset->mutex);
    if (pollset->stopping) {
        pthread_mutex_unlock(&pollset->mutex);
        free(entry);
        return -1;
    }
    pollset->next_token++;
    if (pollset->next_token == 0) {
        pollset->next_token++;
    }
    entry->token = pollset->next_token;
    entry->fd = fd;
    entry->item = item;
    entry->next = pollset->entries;
    pollset->entries = entry;
    pollset->ops.retain(item);
    pthread_mutex_unlock(&pollset->mutex);
    slipstream_pollset_wake(pollset);
    return 0;
}

void slipstream_pollset_remove(slipstream_pollset_t* pollset, void* item) {
    if (pollset == NULL || item == NULL) {
        return;
    }

    slipstream_pollset_entry_t* removed = NULL;
    pthread_mutex_lock(&pollset->mutex);
    slipstream_pollset_entry_t** link = &pollset->entries;
    while (*link != NULL) {
        if ((*link)->item == item) {
            removed = *link;
            *link = removed->next;
            break;
        }
        link = &(*link)->next;
    }
    pthread_mutex_unlock(&pollset->mutex);
    if (removed != NULL) {
        slipstream_pollset_wake(pollset);
        pollset->ops.release(removed->item);
        free(removed);
    }
}

void slipstream_pollset_destroy(slipstream_pollset_t* pollset) {
    if (pollset == NULL) {
        return;
    }
    pthread_mutex_lock(&pollset->mutex);
    pollset->stopping = true;
    pthread_mutex_unlock(&pollset->mutex);
    slipstream_pollset_wake(pollset);
    pthread_join(pollset->thread, NULL);

    slipstream_pollset_entry_t* entry = pollset->entries;
    while (entry != NULL) {
        slipstream_pollset_entry_t* next = entry->next;
        pollset->ops.release(entry->item);
        free(entry);
        entry = next;
    }
    close(pollset->wake_pipe[0]);
    close(pollset->wake_pipe[1]);
    pthread_mutex_destroy(&pollset->mutex);
    free(pollset);
}
