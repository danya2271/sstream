/* Deterministic reply trials. Time and RTT are in microseconds. */
#include <stdio.h>
#include "slipstream_reply.h"
#include "slipstream_schedule.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)

static size_t tick(slipstream_reply_t* r, uint64_t now, uint64_t sent, uint64_t delivered,
                   size_t mtu, size_t tried, size_t room) {
    return slipstream_reply_budget(r, now, sent, delivered, 0, mtu, tried, room, 1080, 100000, false);
}

int main(void) {
    slipstream_reply_t r = {0};
    CHECK(tick(&r, 1, 0, 0, 650, 0, 1080) == 850 && !r.probe);
    CHECK(tick(&r, 2, 0, 0, 850, 0, 1080) == 850);
    CHECK(tick(&r, 600002, 20, 16000, 850, 0, 910) == 850 && !r.probe);
    CHECK(tick(&r, 1200002, 40, 32000, 850, 0, 1080) == 930);
    CHECK(r.accepted == 850 && !r.testing);
    CHECK(tick(&r, 1210000, 41, 32000, 850, 0, 910) == 850);
    slipstream_reply_t failed = r;
    CHECK(tick(&failed, 1300000, 45, 35000, 850, 930, 1080) == 850 && !failed.probe);
    /* A delayed ACK must not override a loss or bypass the retry window. */
    CHECK(tick(&failed, 1400000, 47, 37000, 930, 930, 1080) == 850);
    CHECK(tick(&failed, 31400000, 60, 48000, 850, 850, 1080) == 850);
    CHECK(tick(&failed, 32000000, 80, 64000, 850, 850, 1080) == 930);
    CHECK(tick(&r, 1300000, 45, 35000, 930, 0, 1080) == 930 && r.testing);
    CHECK(tick(&r, 1400000, 48, 38000, 930, 0, 1080) == 930);
    slipstream_reply_t flat = r;
    CHECK(tick(&flat, 2000000, 68, 54000, 930, 0, 1080) == 930 && flat.testing);
    CHECK(tick(&flat, 2600000, 88, 70000, 930, 0, 1080) == 850 && !flat.testing);
    CHECK(tick(&r, 2000000, 68, 56000, 930, 0, 1080) == 1000 && r.accepted == 930);
    CHECK(tick(&r, 2100000, 71, 59000, 1000, 0, 1080) == 1000);
    CHECK(tick(&r, 2200000, 74, 62000, 1000, 0, 1080) == 1000);
    CHECK(tick(&r, 2800000, 94, 81000, 1000, 0, 1080) == 1080 && r.accepted == 1000);
    CHECK(tick(&r, 2900000, 96, 83000, 1080, 0, 1080) == 1080);
    CHECK(tick(&r, 3000000, 99, 86000, 1080, 0, 1080) == 1080);
    CHECK(tick(&r, 3600000, 119, 106000, 1080, 0, 1080) == 1080 && r.accepted == 1080 && !r.probe);
    /* No new sends during idle, then an abrupt black hole. */
    CHECK(tick(&r, 5000000, 119, 106000, 1080, 0, 1080) == 1080);
    CHECK(tick(&r, 5200000, 124, 106000, 1080, 0, 1080) == 850 && r.accepted == 850);
    CHECK(!r.probe && failed.probe == 930);

    slipstream_rx_t rx = {0};
    slipstream_rx_note(&rx, 1080);
    for (unsigned i = 0; i < 6; ++i) slipstream_rx_note(&rx, 930);
    CHECK(slipstream_rx_size(&rx) == 930 && rx.replies == 7);
    CHECK(slipstream_rx_size(&rx) == 0 && rx.replies == 7);
    slipstream_poll_sample_t polls = { 1, 0, 0 };
    CHECK(slipstream_poll_interval(&polls, 400001, 40, 20, 0, true) == 12800);
    slipstream_share_t quiet = { .role = SS_INTERACTIVE, .quiet_until = 1000 };
    slipstream_share_t live = { .role = SS_BULK };
    CHECK(slipstream_route_rank(&quiet, 900, 0, 0, true, false) >
          slipstream_route_rank(&live, 900, 0, 0, true, false));
    CHECK(slipstream_route_rank(&quiet, 900, 0, 5, false, true) == 5);
    CHECK(slipstream_route_rank(&quiet, 1000, 0, 0, true, false) == 0);
    return 0;
}
