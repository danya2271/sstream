#ifndef SLIPSTREAM_OUTPUT_H
#define SLIPSTREAM_OUTPUT_H

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <picoquic_internal.h>

/* Each executable has one QUIC loop. Only that loop touches the TCP output
 * queues and their total allocation. The fast path never allocates. */
typedef struct {
    uint8_t* queue;
    size_t capacity, offset, pending;
    uint64_t delivered, credited, deadline;
    bool fin;
} slipstream_output_t;

#define STREAM_WINDOW (128u * 1024u)
#define QUEUE_BUDGET (64u * 1024u * 1024u)
static size_t queue_allocated;

static void free_queue(slipstream_output_t* stream) {
    queue_allocated -= stream->capacity;
    free(stream->queue);
    stream->queue = NULL;
    stream->capacity = stream->offset = stream->pending = 0;
}

/* Credit follows bytes actually accepted by TCP, not just decoded by QUIC.
 * Do not give a stream more than one bounded window of outstanding data. */
static int grant_credit(slipstream_output_t* stream, picoquic_cnx_t* cnx, uint64_t id) {
    uint64_t limit = stream->delivered + STREAM_WINDOW;
    if (stream->fin || stream->delivered < stream->credited + STREAM_WINDOW / 4) return 0;
    picoquic_stream_head_t* head = picoquic_find_stream(cnx, id);
    if (!head || head->fin_received || head->reset_received || limit <= head->maxdata_local) return 0;
    uint8_t frame[32];
    int more = 0, pure = 1;
    uint8_t* end = picoquic_format_max_stream_data_frame(cnx, head, frame, frame + sizeof(frame), &more, &pure, limit);
    if (end == frame || picoquic_queue_misc_frame(cnx, frame, (size_t)(end - frame), pure,
            picoquic_packet_context_application) != 0) return -1;
    stream->credited = stream->delivered;
    return 0;
}

static int queue_bytes(slipstream_output_t* stream, const uint8_t* bytes, size_t length) {
    if (length > STREAM_WINDOW - stream->pending) return -1;
    size_t need = stream->pending + length;
    if (need > stream->capacity) {
        size_t capacity = stream->capacity ? stream->capacity : 4096;
        while (capacity < need) capacity *= 2;
        if (capacity - stream->capacity > QUEUE_BUDGET - queue_allocated) return -1;
        uint8_t* grown = realloc(stream->queue, capacity);
        if (!grown) return -1;
        stream->queue = grown;
        queue_allocated += capacity - stream->capacity;
        stream->capacity = capacity;
    }
    if (stream->offset + need > stream->capacity) {
        memmove(stream->queue, stream->queue + stream->offset, stream->pending);
        stream->offset = 0;
    }
    memcpy(stream->queue + stream->offset + stream->pending, bytes, length);
    stream->pending = need;
    return 0;
}

static int flush_tcp(slipstream_output_t* stream, picoquic_cnx_t* cnx, uint64_t id,
                     int fd, const uint8_t* data, size_t length) {
    if (length && stream->pending) {
        if (queue_bytes(stream, data, length)) return -1;
        length = 0;
    }
    bool queued = stream->pending != 0;
    if (queued) {
        data = stream->queue + stream->offset;
        length = stream->pending;
    }
    while (length) {
        ssize_t sent = send(fd, data, length, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (sent < 0 && errno == EINTR) continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!queued && queue_bytes(stream, data, length)) return -1;
            if (!stream->deadline) stream->deadline = picoquic_current_time() + 60000000;
            break;
        }
        if (sent <= 0) return -1;
        stream->deadline = 0;
        stream->delivered += (size_t)sent;
        data += sent;
        length -= (size_t)sent;
        if (queued) {
            stream->offset += (size_t)sent;
            stream->pending -= (size_t)sent;
        }
    }
    if (!stream->pending && stream->queue) free_queue(stream);
    return grant_credit(stream, cnx, id);
}
#endif
