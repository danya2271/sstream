#ifndef SLIPSTREAM_SHORT_H
#define SLIPSTREAM_SHORT_H
/* Included by the generated picoquic sender and its native unit test. */
#include <string.h>
#include "picoquic_utils.h"
#include "slipstream_schedule.h"

/* At most one small, contiguous burst per 125 ms per connection. Only
 * protect client-initiated bidirectional streams; never copy control data.
 * The sender assigns send_sequence to this packet during finalization. */
static void slipstream_short_note(picoquic_cnx_t* cnx, picoquic_path_t* path, uint64_t now,
        const uint8_t* frame, const uint8_t* end) {
    const slipstream_share_t* share = (const slipstream_share_t*)path->app_path_ctx;
    slipstream_short_t* q = share ? share->pending : NULL;
    if (!q || frame >= end || !PICOQUIC_IN_RANGE(*frame, picoquic_frame_type_stream_range_min,
        picoquic_frame_type_stream_range_max)) return;
    uint64_t id, off;
    size_t n, header;
    int fin;
    if (picoquic_parse_stream_header(frame, (size_t)(end - frame), &id, &off, &n, &fin, &header) ||
        fin || !n || n > SLIPSTREAM_SHORT_MAX || (id & 3) || header + n > (size_t)(end - frame)) return;
    picoquic_stream_head_t* s = picoquic_find_stream(cnx, id);
    if (!s || s->stream_priority > 2 || s->sent_offset != off + n) return;
    if (!q->at || now - q->at >= 125000) {
        *q = (slipstream_short_t){ .at = now, .stream = id, .start = off, .end = off };
    }
    if (q->stream != id || now - q->at > 32000 || q->end != off ||
        off + n - q->start > SLIPSTREAM_SHORT_MAX || q->count == SLIPSTREAM_SHORT_PARTS) return;
    q->parts[q->count++] = (slipstream_part_t){path->unique_path_id, path->pkt_ctx.send_sequence, off, (unsigned)n, 0};
    q->end += n;
}

/* A deactivated path or an ACK/loss may already have retired the packet.
 * Leave all ordinary loss accounting and retransmission queues untouched. */
static const uint8_t* slipstream_short_data(picoquic_cnx_t* cnx, uint64_t stream, const slipstream_part_t* part) {
    int i = picoquic_get_path_id_from_unique(cnx, part->path);
    if (i < 0) return NULL;
    picoquic_packet_t* p = cnx->path[i]->pkt_ctx.pending_last;
    for (unsigned look = 0; p && p->sequence_number > part->sequence && look < 24; look++) p = p->packet_previous;
    if (!p || p->sequence_number != part->sequence || p->is_ack_trap ||
        p->ptype != picoquic_packet_1rtt_protected || p->length > sizeof(p->bytes)) return NULL;
    for (size_t pos = p->offset; pos < p->length;) {
        size_t used;
        int pure;
        const uint8_t* frame = p->bytes + pos;
        size_t left = p->length - pos;
        if (PICOQUIC_IN_RANGE(*frame, picoquic_frame_type_stream_range_min, picoquic_frame_type_stream_range_max)) {
            uint64_t id, off;
            size_t n;
            int fin;
            if (picoquic_parse_stream_header(frame, left, &id, &off, &n, &fin, &used) || used + n > left) return NULL;
            if (id == stream && off == part->offset && n == part->length) return frame + used;
            used += n;
        } else if (picoquic_skip_frame(frame, left, &used, &pure)) return NULL;
        if (!used || used > left) return NULL;
        pos += used;
    }
    return NULL;
}

/* Use another path only if QUIC has already scheduled bulk traffic there.
 * The caller commits the prefix only if new stream data follows it. Keep
 * room for the length varint and bulk frame; never create a new wakeup. */
static uint8_t* slipstream_short_repeat(picoquic_cnx_t* cnx, picoquic_path_t* path, uint64_t now,
        uint8_t* out, uint8_t* end) {
    const slipstream_share_t* share = (const slipstream_share_t*)path->app_path_ctx;
    slipstream_short_t* q = share ? share->pending : NULL;
    if (!q || !q->count || now - q->at < 16000 || now - q->at > 110000 ||
        path->path_is_standby || path->path_is_demoted || path->nb_retransmit || end - out < 36) return out;
    unsigned i = 0;
    while (i < q->count && q->parts[i].used == q->parts[i].length) i++;
    if (i == q->count) return out;
    picoquic_stream_head_t* s = picoquic_find_stream(cnx, q->stream);
    if (!s || s->reset_requested || s->reset_sent || s->stream_priority > 2 || s->sent_offset != q->end) {
        q->count = 0;
        return out;
    }
    for (; i < q->count; i++) {
        slipstream_part_t* part = &q->parts[i];
        if (part->used == part->length || part->path == path->unique_path_id) continue;
        uint64_t off = part->offset + part->used;
        const uint8_t* data = slipstream_short_data(cnx, q->stream, part);
        if (!data || picoquic_check_sack_list(&s->sack_list, off, part->offset + part->length - 1)) {
            part->used = part->length;
            continue;
        }
        uint8_t* payload = picoquic_format_stream_frame_header(out, end, q->stream, off);
        if (!payload || end - payload <= 24) return out;
        size_t n = part->length - part->used;
        if (n > (size_t)(end - payload) - 24) n = (size_t)(end - payload) - 24;
        *out |= 2;
        payload = picoquic_frames_varint_encode(payload, end, n);
        if (!payload || (size_t)(end - payload) < n) return out;
        memcpy(payload, data + part->used, n);
        part->used += (unsigned)n;
        return payload + n;
    }
    return out;
}

/* Do not set is_pure_ack speculatively: an active TCP socket may have
 * drained since the scheduler chose it. In that case the prefix is unused. */
static uint8_t* slipstream_short_finish(uint8_t* start, uint8_t* fresh, uint8_t* end, int* is_pure_ack) {
    if (fresh == start) return end;
    if (end == fresh) return start;
    *is_pure_ack = 0;
    return end;
}
#endif
