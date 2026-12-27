/* Exercise the sender's pending-queue lookup without a clock or sockets. */
#include "slipstream-internal.h"
#include "slipstream_short.h"
#include <stdio.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static int64_t compare_ids(void* a, void* b) {
    return (int64_t)((picoquic_stream_head_t*)a)->stream_id - (int64_t)((picoquic_stream_head_t*)b)->stream_id;
}

static void* stream_value(picosplay_node_t* node) {
    return (uint8_t*)node - offsetof(picoquic_stream_head_t, stream_node);
}

int main(void) {
    picoquic_stream_head_t s = { .stream_id = 4, .stream_priority = 2, .sent_offset = 80 };
    picoquic_sack_list_init(&s.sack_list);
    slipstream_short_t q = {0};
    slipstream_share_t share = { .pending = &q };
    picoquic_path_t src = { .unique_path_id = 19, .app_path_ctx = &share };
    picoquic_path_t dst = { .unique_path_id = 42, .app_path_ctx = &share };
    picoquic_path_t* paths[] = { &dst, &src };
    picoquic_cnx_t cnx = { .path = paths, .nb_paths = 2, .is_multipath_enabled = 1, .client_mode = 1 };
    cnx.stream_tree.root = &s.stream_node;
    cnx.stream_tree.comp = compare_ids;
    cnx.stream_tree.node_value = stream_value;
    cnx.stream_tree.size = 1;
    /* A PING and a STREAM frame with an explicit length. */
    picoquic_packet_t original = { .ptype = picoquic_packet_1rtt_protected, .sequence_number = 17,
        .offset = 8, .length = 93, .bytes = { [8] = 1, 0x0a, 4, 0x40, 80 } };
    for (unsigned j = 0; j < 80; j++) original.bytes[13+j] = (uint8_t)(j+1);
    picoquic_packet_t later = { .sequence_number = 18, .packet_previous = &original };
    src.pkt_ctx.send_sequence = 17;
    src.pkt_ctx.pending_last = &later;
    uint8_t out[128] = {0};
    uint8_t* end = out + sizeof(out);
    const uint64_t now = 1000000;
    slipstream_short_note(&cnx, &src, now, original.bytes+9, original.bytes+original.length);
    CHECK(q.count == 1 && q.end == 80 && q.parts[0].path == 19);
    const slipstream_short_t saved = q;
    CHECK(slipstream_short_repeat(&cnx, &src, now+20000, out, end) == out);
    CHECK(slipstream_short_repeat(&cnx, &dst, now+1000, out, end) == out);
    CHECK(slipstream_short_repeat(&cnx, &dst, now+111000, out, end) == out);
    CHECK(slipstream_short_repeat(&cnx, &dst, now+20000, out, out+30) == out);
    dst.path_is_standby = 1;
    CHECK(slipstream_short_repeat(&cnx, &dst, now+20000, out, end) == out);
    dst.path_is_standby = 0;
    CHECK(q.parts[0].used == 0);
    /* Small packets split a copy. Every byte must map to its original offset. */
    size_t total = 0;
    for (unsigned j=0; j<5 && total<80; j++) {
        uint8_t* next = slipstream_short_repeat(&cnx, &dst, now+20000+j*1000, out, out+60);
        uint64_t id, off;
        size_t len, header;
        int fin;
        CHECK(next > out && next <= out+38);
        CHECK(!picoquic_parse_stream_header(out, (size_t)(next-out), &id, &off, &len, &fin, &header));
        CHECK(!fin && id == 4 && off == total && len > 0 && total+len <= 80);
        CHECK(!memcmp(out+header, original.bytes+13+total, len));
        total += len;
    }
    CHECK(total == 80 && s.sent_offset == 80 && cnx.data_sent == 0);
    CHECK(slipstream_short_repeat(&cnx, &dst, now+30000, out, end) == out);
    int ack = 1;
    CHECK(slipstream_short_finish(out, out+6, out+6, &ack) == out && ack == 1);
    CHECK(slipstream_short_finish(out, out, out+7, &ack) == out+7 && ack == 1);
    CHECK(slipstream_short_finish(out, out+6, out+7, &ack) == out+7 && !ack);
    q = saved;
    cnx.nb_paths = 1;
    CHECK(slipstream_short_repeat(&cnx, &dst, now+20000, out, end) == out);
    cnx.nb_paths = 2;
    q = saved;
    later.packet_previous = NULL;
    CHECK(slipstream_short_repeat(&cnx, &dst, now+20000, out, end) == out);
    later.packet_previous = &original;
    q = saved;
    s.reset_requested = 1;
    CHECK(slipstream_short_repeat(&cnx, &dst, now+20000, out, end) == out);
    s.reset_requested = 0;
    q = saved;
    CHECK(!picoquic_update_sack_list(&s.sack_list, 0, 79, now+10000));
    CHECK(slipstream_short_repeat(&cnx, &dst, now+20000, out, end) == out);
    picoquic_sack_list_free(&s.sack_list);
    return 0;
}
