#ifndef SLIPSTREAM_TIER_H
#define SLIPSTREAM_TIER_H

#include <stdbool.h>
#include <stdint.h>
#include "slipstream_limits.h"

/* Client only. Compare useful stream bytes/s and DNS replies/s, not the
 * number of queued packets. qloss is an estimate: replies can cross windows. */
typedef struct {
    uint64_t rate, replies, efficiency, rtt, qloss;
    unsigned paths;
} slipstream_window_t;

typedef struct {
    slipstream_window_t first, previous, baseline;
    uint64_t retry_at, deadline, reference, reply_rate;
    unsigned cap, samples, congested, changed;
} slipstream_tier_t;

enum { SS_UNDECIDED, SS_SHARED, SS_SCALING, SS_OPEN };

static inline uint64_t slipstream_threshold(const slipstream_tier_t* t) {
    uint64_t floor = t->previous.rate / 3;
    return floor < 4096 ? 4096 : floor > 32768 ? 32768 : floor;
}

static inline slipstream_window_t slipstream_average(slipstream_window_t a, slipstream_window_t b) {
    return (slipstream_window_t){ (a.rate + b.rate) / 2, (a.replies + b.replies) / 2,
        (a.efficiency + b.efficiency) / 2, (a.rtt + b.rtt) / 2, (a.qloss + b.qloss) / 2, b.paths };
}

static inline bool slipstream_worth_keeping(slipstream_window_t base, slipstream_window_t test) {
    /* Do not trade a noticeable slowdown or a latency spike for fewer queries. */
    if (test.rate * 100 < base.rate * 94 || test.replies * 10 < base.replies * 9 ||
        test.rtt > base.rtt * 5 / 4 + 10000 || test.qloss > base.qloss + 40) return false;
    return test.efficiency * 100 >= base.efficiency * 105 || test.qloss + 45 <= base.qloss ||
        test.rate * 100 >= base.rate * 106 || test.rtt * 5 < base.rtt * 4;
}

/* cap=0 means no local ceiling. A warm start is deliberately short: an old
 * provider estimate is never evidence for writing another history entry. */
static inline void slipstream_seed(slipstream_tier_t* t, unsigned cap, uint64_t rate) {
    if (cap >= 3 && cap < SLIPSTREAM_MAX_RESOLVER_PATHS && rate) {
        *t = (slipstream_tier_t){ .cap = cap, .reference = rate };
    }
}

/* Feed one direction only. Never attribute a duplex window to either
 * controller: one DNS query can carry data in both directions. */
static unsigned slipstream_tier(slipstream_tier_t* t, uint64_t now,
        slipstream_window_t w, unsigned maximum, bool sustained) {
    if (t->reference && t->retry_at && now >= t->retry_at) *t = (slipstream_tier_t){0};
    if (!sustained || w.paths < 3 || !w.replies || !w.rtt || w.rate < slipstream_threshold(t)) {
        /* An interrupted comparison does not imply a failed network. */
        *t = (slipstream_tier_t){ .cap = t->reference ? t->cap : 0,
            .reference = t->reference, .reply_rate = t->reference ? t->reply_rate : 0,
            .retry_at = t->retry_at };
        return SS_UNDECIDED;
    }
    if (t->reference) {
        if (!t->retry_at) t->retry_at = now + 3500000;
        if (w.qloss < 50 || w.rate * 4 < t->reference * 3 || w.rate * 5 > t->reference * 6) t->changed++;
        else t->changed = 0;
        if (t->changed >= 2 || t->cap >= maximum ||
            (!t->reply_rate && w.rate * 4 > t->reference * 5))
            *t = (slipstream_tier_t){ .first = w.paths >= 4 ? w : (slipstream_window_t){0} };
        return SS_UNDECIDED;
    }
    if (t->baseline.paths) {
        if (now >= t->deadline || w.paths != t->cap || w.rate * 2 < t->baseline.rate) {
            *t = (slipstream_tier_t){ .retry_at = now + 15000000 };
            return SS_UNDECIDED;
        }
        /* Count the first interval as settling time: old queries and
         * retransmissions are still in flight on the former pool. */
        if (++t->samples == 1) return SS_UNDECIDED;
        if (t->samples == 2) {
            t->previous = w;
            return SS_UNDECIDED;
        }
        slipstream_window_t reduced = slipstream_average(t->previous, w);
        if (slipstream_worth_keeping(t->baseline, reduced)) {
            *t = (slipstream_tier_t){ .cap = w.paths, .reference = reduced.rate,
                .retry_at = now + 30000000, .previous = reduced, .reply_rate = reduced.replies };
            return SS_SHARED;
        }
        *t = (slipstream_tier_t){ .retry_at = now + 15000000 };
        return SS_UNDECIDED;
    }
    if (now < t->retry_at) return SS_UNDECIDED;
    /* Three interactive paths are not a saturated baseline. */
    if (w.paths < 4 && maximum > 3) return SS_UNDECIDED;
    if (!t->first.paths) t->first = w;
    bool grew = w.paths >= t->first.paths + 2;
    bool plateau = grew && w.replies * 100 <= t->first.replies * 112 &&
        w.rate * 100 <= t->first.rate * 120;
    /* Download replies may grow fuller, not more numerous, as paths
     * join. Do not cut a growing transfer based on query loss alone. */
    bool ramping = w.rate * 100 >= t->first.rate * 125 &&
        t->previous.rate * 100 >= t->first.rate * 120;
    bool scaling = grew && (ramping || (w.replies * 100 >= t->first.replies * 125 &&
        w.rate * 100 >= t->first.rate * 120));
    bool stable = t->previous.paths && w.rate * 4 >= t->previous.rate * 3 &&
        w.rate * 3 <= t->previous.rate * 4;
    if (w.qloss >= 150) t->congested++;
    else t->congested = 0;
    t->samples++;
    /* If the ramp-up was too quick to observe, require persistent losses
     * and a stable rate. Avoid halving a healthy, fast independent pool. */
    bool pressure = t->congested >= 3 && w.qloss >= 260 && !scaling && !ramping;
    bool saturated = w.qloss >= 230 && t->previous.qloss >= 200 &&
        w.replies * 10 <= t->previous.replies * 11 && w.replies * 10 >= t->previous.replies * 9;
    if (w.paths >= 5 && t->samples >= 3 && stable && saturated && (plateau || pressure)) {
        t->baseline = slipstream_average(t->previous, w);
        t->cap = w.paths <= 6 ? w.paths - 2 : (w.paths + 1) / 2;
        t->reply_rate = t->baseline.replies;
        t->deadline = now + 7000000;
        t->samples = 0;
    } else if (stable && w.paths == maximum && t->samples >= 3 && (scaling || (w.qloss < 185 && t->previous.qloss < 210))) {
        *t = (slipstream_tier_t){ .previous = slipstream_average(t->previous, w), .retry_at = now + 20000000 };
        return scaling ? SS_SCALING : SS_OPEN;
    }
    t->previous = w;
    return SS_UNDECIDED;
}
#endif
