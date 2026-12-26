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
    return 0;
}
