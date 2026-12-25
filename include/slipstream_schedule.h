#ifndef SLIPSTREAM_SCHEDULE_H
#define SLIPSTREAM_SCHEDULE_H

#include <stdint.h>
#include <stdbool.h>

/* The sender calls this only for peers already authorized by the QUIC
 * scheduler (priority, pacing and congestion window). Use a short epoch so
 * a path returning from standby never has a large backlog to catch up on. */
typedef struct {
    uint64_t epoch, origin;
    unsigned weight;
    unsigned query_limit; /* Optional client-side resolver cap, independent of weight. */
} slipstream_share_t;

static inline uint64_t slipstream_send_rank(slipstream_share_t* share, uint64_t now,
                                           uint64_t sent, uint64_t last) {
    if (!share || !share->weight) return last;
    if (share->epoch != now / 100000 || sent < share->origin) {
        share->epoch = now / 100000;
        share->origin = sent;
    }
    return (sent - share->origin) * 1024 / share->weight;
}

/* Use relative goodput, not absolute link rates. Keep at least a quarter
 * share for each eligible peer so a temporary slowdown can recover. */
static inline unsigned slipstream_weight(uint64_t rate, uint64_t peak) {
    if (!peak || rate >= peak) return 100;
    return 25 + (unsigned)(75 * rate / peak);
}

typedef struct {
    uint64_t previous, trial, trial_until, retry, hold_until;
    unsigned cap, declines, direction;
} slipstream_tier_t;

/* Compare adjacent saturated intervals in the same direction. Test one
 * fewer path after sustained degradation, and undo unhelpful reductions. */
static inline unsigned slipstream_tier(slipstream_tier_t* t, uint64_t now, unsigned n,
                                      unsigned direction, uint64_t rate) {
    if (!direction || n < 2 || t->direction != direction) {
        *t = (slipstream_tier_t){ .direction = direction, .previous = rate, .cap = 6 };
    } else if (t->trial) {
        if (rate >= t->trial + t->trial / 20) {
            t->trial = 0;
            t->retry = t->hold_until = now + 60000000;
            t->previous = rate;
        } else if (now >= t->trial_until) {
            t->cap++;
            t->trial = 0;
            t->retry = t->hold_until = now + 60000000;
            t->previous = rate;
        }
    } else if (now >= t->retry) {
        if (t->cap < 6 && now >= t->hold_until) {
            t->cap++;
            t->retry = now + 4000000;
            t->previous = rate;
        } else if (t->cap >= 6 && rate < t->previous * 3 / 4) {
            if (++t->declines >= 2 && n > 2) {
                t->cap = n - 1;
                t->trial = rate;
                t->trial_until = now + 4000000;
                t->declines = 0;
            }
        } else {
            t->declines = 0;
            t->previous = (t->previous + rate) / 2;
        }
    }
    return t->cap;
}
#endif
