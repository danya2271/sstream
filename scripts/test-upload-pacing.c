/* Deterministic checks for per-path upload pacing (microseconds). */
#include <stdio.h>
#include "slipstream_schedule.h"

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main(void) {
    const uint64_t dt = SLIPSTREAM_UPLOAD_SAMPLE_US;
    slipstream_upload_sample_t a = {0}, b = {0};
    CHECK(slipstream_upload_interval(&a, dt, 1000, 100, 100, 0, true) == 0);
    /* A single loss must not throttle a quiet route. */
    CHECK(slipstream_upload_interval(&a, 2 * dt, 1500, 200, 100, 0, true) == 0);
    /* 14 delivered and two lost: exactly 12.5%. */
    uint64_t gap = slipstream_upload_interval(&a, 3 * dt, 2900, 400, 100, 0, true);
    CHECK(gap == 24285);
    CHECK(slipstream_upload_interval(&b, 3 * dt, 2900, 400, 100, 0, true) == 0);
    CHECK(slipstream_upload_interval(&b, 4 * dt, 4400, 600, 100, 0, true) == 0);
    /* The cap applies before smoothing. Clean samples release it faster. */
    uint64_t reduced = slipstream_upload_interval(&a, 4 * dt, 3300, 700, 100, gap, true);
    CHECK(reduced == (gap + 48000) / 2);
    gap = slipstream_upload_interval(&a, 5 * dt, 5000, 800, 100, reduced, true);
    CHECK(gap == reduced * 85 / 100);
    CHECK(slipstream_upload_interval(&a, 6 * dt, 6500, 800, 100, gap, true) == gap * 75 / 100);
    /* Idle, counter reset, a standby path or a direction change clears pacing. */
    CHECK(slipstream_upload_interval(&a, 10 * dt, 8000, 1300, 100, gap, true) == 0);
    CHECK(slipstream_upload_interval(&a, 11 * dt, 1000, 200, 100, gap, true) == 0);
    CHECK(slipstream_upload_interval(&a, 12 * dt, 2000, 500, 100, gap, false) == 0);
    CHECK(slipstream_upload_interval(&a, 13 * dt, 3000, 500, 100, 0, true) == 0);
    /* Honor a previously scheduled earlier wakeup, including other paths. */
    slipstream_share_t share = { .upload_gap_us = 10000 };
    uint64_t wake = 3000;
    CHECK(!slipstream_upload_ready(&share, 2000, 1000, &wake) && wake == 3000);
    wake = UINT64_MAX;
    CHECK(!slipstream_upload_ready(&share, 2000, 1000, &wake) && wake == 11000);
    CHECK(slipstream_upload_ready(&share, 11000, 1000, &wake));
    /* The interactive route wins short requests. Sending and polling use
     * different weights, but never override QUIC path eligibility. */
    slipstream_share_t quick = { .role = SS_INTERACTIVE, .weight = 50, .poll_weight = 50 };
    slipstream_share_t bulk = { .role = SS_BULK, .weight = 100, .poll_weight = 25 };
    CHECK(slipstream_route_rank(&quick, dt, 0, 7, true, false) <
          slipstream_route_rank(&quick, dt, 0, 19, true, false));
    CHECK(slipstream_route_rank(&quick, dt, 0, 19, true, false) <
          slipstream_route_rank(&bulk, dt, 0, 7, true, false));
    CHECK(slipstream_route_rank(NULL, dt, 0, 7, true, false) == 7);
    /* Both paths must start the weighted epoch at the same byte count.
     * Interactive ranks only compare role and time, not byte counters. */
    CHECK(slipstream_route_rank(&quick, dt, 0, 7, false, false) == 1);
    CHECK(slipstream_route_rank(&bulk, dt, 0, 7, false, false) == 1);
    CHECK(slipstream_route_rank(&bulk, dt, 100, 7, false, false) <
          slipstream_route_rank(&quick, dt, 100, 7, false, false));
    CHECK(slipstream_route_rank(&bulk, dt, 100, 7, false, true) >
          slipstream_route_rank(&quick, dt, 100, 7, false, true));
    slipstream_tier_t up = {0}, down = {0};
    CHECK(slipstream_tier(&up, dt, 12, SS_UPLOAD, 100000) == 12);
    CHECK(slipstream_tier(&down, dt, 12, SS_DOWNLOAD, 100000) == 12);
    CHECK(slipstream_tier(&up, dt * 2, 12, SS_UPLOAD, 50000) == 12);
    CHECK(slipstream_tier(&up, dt * 3, 12, SS_UPLOAD, 50000) == 11);
    CHECK(down.cap == 12 && !down.trial);
    return 0;
}
