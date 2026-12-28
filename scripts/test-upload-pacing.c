/* Deterministic checks for per-path upload pacing (microseconds). */
#include <stdio.h>
#include "slipstream_schedule.h"
#include "slipstream_tier.h"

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
    /* The fourfold RTT guard is independent of route ordering. */
    CHECK(slipstream_poll_pair_ok(100000, 399999));
    CHECK(slipstream_poll_pair_ok(155000, 100000));
    CHECK(!slipstream_poll_pair_ok(100000, 400000));
    CHECK(!slipstream_poll_pair_ok(320000, 75000));
    CHECK(!slipstream_poll_pair_ok(0, 100000));
    /* Optional polls have an independent, bounded interval. */
    slipstream_poll_sample_t polls = {0};
    CHECK(!slipstream_poll_interval(&polls, dt, 0, 0, 0, true));
    CHECK(slipstream_poll_interval(&polls, 2 * dt, 25, 20, 0, true) == 10400);
    CHECK(slipstream_poll_interval(&polls, 3 * dt, 50, 45, 12000, true) == 9000);
    CHECK(slipstream_poll_interval(&polls, 4 * dt, 60, 49, 0, true) == 40000);
    CHECK(!slipstream_poll_interval(&polls, 5 * dt, 70, 53, 40000, false));
    CHECK(!slipstream_poll_interval(&polls, 6 * dt, 80, UINT64_MAX, 40000, true));
    CHECK(!slipstream_poll_interval(&polls, 7 * dt, 90, 60, 40000, true));
    CHECK(!slipstream_poll_interval(&polls, 12 * dt, 100, 64, 40000, true));
    CHECK(slipstream_poll_interrupted(&polls, 13 * dt, 110, 64));
    CHECK(slipstream_poll_interrupted(&polls, 13 * dt, 110, 65));
    CHECK(!slipstream_poll_interrupted(&polls, 13 * dt, 110, 66));
    CHECK(!slipstream_poll_interrupted(&polls, 13 * dt, 100, 64));
    CHECK(!slipstream_poll_interrupted(&polls, 13 * dt, 110, UINT64_MAX));
    CHECK(!slipstream_poll_interrupted(&polls, 13 * dt, 110, 0));
    CHECK(!slipstream_poll_interrupted(&polls, 16 * dt, 110, 64));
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
    slipstream_share_t weak = { .role = SS_SUPPORT, .poll_gap_us = 10000 };
    CHECK(slipstream_route_rank(&bulk, dt, 0, 100, true, false) >
          slipstream_route_rank(&weak, dt, 0, 1, true, false));
    bulk.download = weak.download = true;
    CHECK(slipstream_route_rank(&bulk, dt, 0, 100, true, false) <
          slipstream_route_rank(&weak, dt, 0, 1, true, false));
    CHECK(!slipstream_poll_ready(&weak, 10999, 1000));
    CHECK(slipstream_poll_ready(&weak, 11000, 1000));
    CHECK(slipstream_upload_ready(&weak, 1001, 1000, &wake));
    CHECK(slipstream_route_rank(&weak, 1001, 0, 1000, false, true) == UINT64_MAX - 1);
    /* Both paths must start the weighted epoch at the same byte count.
     * Interactive ranks only compare role and time, not byte counters. */
    CHECK(slipstream_route_rank(&quick, dt, 0, 7, false, false) == 1);
    CHECK(slipstream_route_rank(&bulk, dt, 0, 7, false, false) == 1);
    CHECK(slipstream_route_rank(&bulk, dt, 100, 7, false, false) <
          slipstream_route_rank(&quick, dt, 100, 7, false, false));
    CHECK(slipstream_route_rank(&bulk, dt, 100, 7, false, true) >
          slipstream_route_rank(&quick, dt, 100, 7, false, true));
    /* Below the old 32 KiB threshold: comparable reply rates, sustained
     * pressure and no corresponding payload gain from doubling the pool. */
    const uint64_t sec = 1000000;
    slipstream_tier_t up = {0}, down = {0};
    slipstream_window_t small = { 12000, 125, 60, 150000, 300, 6 };
    slipstream_window_t large = { 12100, 124, 52, 200000, 365, 12 };
    slipstream_window_t better = { 12200, 125, 79, 160000, 125, 6 };
    CHECK(slipstream_threshold(&up) == 4096);
    CHECK(slipstream_tier(&up, sec, small, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_tier(&up, 2 * sec, large, 12, true) == SS_UNDECIDED && !up.cap);
    CHECK(slipstream_tier(&up, 3 * sec, large, 12, true) == SS_UNDECIDED && up.cap == 6);
    CHECK(!down.cap && !down.baseline.paths);
    slipstream_tier_t trial = up;
    CHECK(slipstream_tier(&up, 4 * sec, small, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_tier(&up, 5 * sec, better, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_tier(&up, 6 * sec, better, 12, true) == SS_SHARED && up.cap == 6);
    CHECK(slipstream_tier(&up, 37 * sec, better, 12, true) == SS_UNDECIDED && !up.cap);
    /* Lower loss alone is insufficient if throughput falls or latency jumps. */
    slipstream_window_t worse = better;
    worse.rate = 8500;
    CHECK(slipstream_tier(&trial, 4 * sec, small, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_tier(&trial, 5 * sec, worse, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_tier(&trial, 6 * sec, worse, 12, true) == SS_UNDECIDED && !trial.cap);
    worse = better;
    worse.rtt = 350000;
    CHECK(!slipstream_worth_keeping(large, worse));
    worse = better;
    worse.qloss = 600;
    CHECK(!slipstream_worth_keeping(large, worse));
    /* Independent capacity, including when a warm start is stale. */
    slipstream_window_t fast = { 220000, 475, 355, 150000, 140, 12 };
    CHECK(slipstream_tier(&down, sec, small, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_tier(&down, 2 * sec, fast, 12, true) == SS_UNDECIDED);
    CHECK(slipstream_threshold(&down) == 32768);
    CHECK(slipstream_tier(&down, 3 * sec, fast, 12, true) == SS_SCALING && !down.cap);
    slipstream_seed(&down, 13, 12000);
    CHECK(!down.cap);
    slipstream_seed(&down, 6, 12000);
    CHECK(down.cap == 6);
    CHECK(slipstream_tier(&down, 4 * sec, small, 12, false) == SS_UNDECIDED && down.cap == 6);
    CHECK(slipstream_tier(&down, 5 * sec, fast, 12, true) == SS_UNDECIDED && !down.cap);
    slipstream_seed(&down, 6, 12000);
    CHECK(slipstream_tier(&down, 6 * sec, small, 6, true) == SS_UNDECIDED && !down.cap);
    return 0;
}
