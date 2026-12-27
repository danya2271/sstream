#ifndef SLIPSTREAM_SCHEDULE_H
#define SLIPSTREAM_SCHEDULE_H

#include <stdint.h>
#include <stdbool.h>
#include "slipstream_limits.h"

/* Roles are local scheduling hints, never sent on the wire. */
enum { SS_UPLOAD = 1, SS_DOWNLOAD = 2 };
enum { SS_NORMAL, SS_INTERACTIVE, SS_BULK, SS_SUPPORT, SS_RESERVE };

/* The sender calls this only for peers already authorized by the QUIC
 * scheduler (priority, pacing and congestion window). Use a short epoch so
 * a path returning from standby never has a large backlog to catch up on. */
typedef struct {
    uint64_t epoch, origin, upload_gap_us;
    unsigned weight, poll_weight, role;
    unsigned query_limit; /* Optional client-side resolver cap, independent of weight. */
} slipstream_share_t;

#define SLIPSTREAM_UPLOAD_SAMPLE_US 400000u

typedef struct {
    uint64_t at, delivered, lost;
} slipstream_upload_sample_t;

/* Estimate per-path spacing from QUIC delivery, not bytes read from TCP.
 * Start only after several losses; a good interval relaxes the cap rather
 * than removing it all at once and immediately overloading the path again. */
static inline uint64_t slipstream_upload_interval(slipstream_upload_sample_t* sample,
        uint64_t now, uint64_t delivered, uint64_t lost, uint64_t mtu,
        uint64_t previous, bool upload) {
    slipstream_upload_sample_t last = *sample;
    *sample = (slipstream_upload_sample_t){ now, delivered, lost };
    if (!upload || !mtu || !last.at || now <= last.at ||
        now - last.at > 3 * SLIPSTREAM_UPLOAD_SAMPLE_US ||
        delivered < last.delivered || lost < last.lost) return 0;

    uint64_t good = delivered - last.delivered;
    uint64_t missed = lost - last.lost;
    if (good >= 4 * mtu && missed > mtu && missed >= (good + 6) / 7) {
        /* At least 12.5% loss. Leave headroom for recovery and smooth
         * the estimate to avoid reacting to every delayed ACK batch. */
        uint64_t gap = mtu * (now - last.at) * 17 / (good * 20);
        if (gap > 48000) gap = 48000;
        return previous ? (previous + gap) / 2 : gap;
    }
    return previous * (missed ? 85 : 75) / 100;
}

/* Optional additional spacing for an Adaptive upload. A zero interval
 * leaves QUIC pacing unchanged. Never postpone an earlier wake-up. */
static inline bool slipstream_upload_ready(const slipstream_share_t* share, uint64_t now,
                                           uint64_t last, uint64_t* wake) {
    if (!share || !share->upload_gap_us || now >= last + share->upload_gap_us) return true;
    if (*wake > last + share->upload_gap_us) *wake = last + share->upload_gap_us;
    return false;
}

/* Use relative goodput, not absolute link rates. Keep at least a quarter
 * share for each eligible peer so a temporary slowdown can recover. */
static inline unsigned slipstream_weight(uint64_t rate, uint64_t peak) {
    if (!peak || rate >= peak) return 100;
    return 25 + (unsigned)(75 * rate / peak);
}

/* Choose only among paths QUIC already admitted. Short requests get
 * first use of responsive paths; bulk can borrow them, never pin streams. */
static inline uint64_t slipstream_route_rank(slipstream_share_t* share, uint64_t now,
        uint64_t sent, uint64_t last, bool interactive, bool poll) {
    if (!share || !share->role) return last;
    /* Break ties between responsive peers by least recent use. Avoid
     * repeatedly choosing path[0] just because it comes first. */
    if (interactive) return (last >> 1) | (share->role == SS_INTERACTIVE ? 0 : (UINT64_C(1) << 63));
    unsigned weight = poll ? share->poll_weight : share->weight;
    if (!weight) return last;
    if (share->epoch != now / 100000 || sent < share->origin) {
        share->epoch = now / 100000;
        share->origin = sent;
    }
    uint64_t rank = (sent - share->origin) * 1024 / weight;
    return rank + 1;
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
        *t = (slipstream_tier_t){ .direction = direction, .previous = rate, .cap = SLIPSTREAM_MAX_RESOLVER_PATHS };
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
        if (t->cap < SLIPSTREAM_MAX_RESOLVER_PATHS && now >= t->hold_until) {
            t->cap++;
            t->retry = now + 4000000;
            t->previous = rate;
        } else if (t->cap >= SLIPSTREAM_MAX_RESOLVER_PATHS && rate < t->previous * 3 / 4) {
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
