#ifndef SLIPSTREAM_SCHEDULE_H
#define SLIPSTREAM_SCHEDULE_H

#include <stdint.h>
#include <stdbool.h>

/* The sender calls this only for peers already authorized by the QUIC
 * scheduler (priority, pacing and congestion window). Use a short epoch so
 * a path returning from standby never has a large backlog to catch up on. */
typedef struct {
    uint64_t epoch, origin, upload_gap_us;
    unsigned weight;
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
