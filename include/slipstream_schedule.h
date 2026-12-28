#ifndef SLIPSTREAM_SCHEDULE_H
#define SLIPSTREAM_SCHEDULE_H

#include <stdint.h>
#include <stdbool.h>
#include "slipstream_limits.h"

/* Roles are local scheduling hints, never sent on the wire. */
enum { SS_UPLOAD = 1, SS_DOWNLOAD = 2 };
enum { SS_NORMAL, SS_INTERACTIVE, SS_BULK, SS_SUPPORT, SS_RESERVE };

/* Only remember where the original bytes are in QUIC's pending queues.
 * No packet/path pointers or additional payload copy survive a send. */
#define SLIPSTREAM_SHORT_PARTS 3u
#define SLIPSTREAM_SHORT_MAX 224u

typedef struct {
    uint64_t path, sequence, offset;
    unsigned length, used;
} slipstream_part_t;

typedef struct {
    uint64_t at, stream, start, end;
    unsigned count;
    slipstream_part_t parts[SLIPSTREAM_SHORT_PARTS];
} slipstream_short_t;

/* Count only authenticated 1-RTT packets. A single PMTU probe does not
 * qualify as a working size; require repeated delivery in the same window. */
typedef struct {
    uint64_t replies;
    unsigned sizes[5];
} slipstream_rx_t;

static const unsigned slipstream_steps[] = {650, 850, 930, 1000, 1080};

static inline void slipstream_rx_note(slipstream_rx_t* rx, uint64_t length) {
    rx->replies++;
    for (unsigned i = 0; i < 5 && length >= slipstream_steps[i]; ++i) rx->sizes[i]++;
}

static inline unsigned slipstream_rx_size(slipstream_rx_t* rx) {
    unsigned size = 0;
    for (unsigned i = 0; i < 5; ++i) {
        if (rx->sizes[i] >= 4) size = slipstream_steps[i];
        rx->sizes[i] = 0;
    }
    return size;
}

/* The sender calls this only for peers already authorized by the QUIC
 * scheduler (priority, pacing and congestion window). Use a short epoch so
 * a path returning from standby never has a large backlog to catch up on. */
typedef struct {
    uint64_t epoch, origin, upload_gap_us, poll_gap_us;
    slipstream_short_t* pending;
    unsigned weight, poll_weight;
    uint8_t role;
    bool download;
    uint64_t quiet_until;
    slipstream_rx_t rx;
    unsigned query_limit; /* Optional client-side resolver cap, independent of weight. */
} slipstream_share_t;

#define SLIPSTREAM_UPLOAD_SAMPLE_US 400000u

typedef struct {
    uint64_t at, delivered, lost;
} slipstream_upload_sample_t;

typedef struct {
    uint64_t at, sent, replies;
} slipstream_poll_sample_t;

/* With only two paths and very different RTTs, spacing the fast path
 * can leave no other timely source of replies. Keep ordinary polling. */
static inline bool slipstream_poll_pair_ok(uint64_t a, uint64_t b) {
    uint64_t fast = a < b ? a : b, slow = a < b ? b : a;
    return fast && slow / 4 < fast;
}

/* If one path goes quiet under load, the others need the full polling
 * budget until the reply clocks settle again. Ignore stale baselines. */
static inline bool slipstream_poll_interrupted(const slipstream_poll_sample_t* sample,
        uint64_t now, uint64_t sent, uint64_t replies) {
    return sample->at && now > sample->at && now - sample->at <= 3 * SLIPSTREAM_UPLOAD_SAMPLE_US &&
        sent > sample->sent && replies != UINT64_MAX && replies >= sample->replies &&
        replies - sample->replies < 2;
}

/* Compare send sequences with authenticated replies per validated path.
 * This is only a hint; never suppress ACKs, stream traffic, retransmits or PTO. */
static inline uint64_t slipstream_poll_interval(slipstream_poll_sample_t* sample,
        uint64_t now, uint64_t sent, uint64_t replies, uint64_t previous, bool download) {
    slipstream_poll_sample_t last = *sample;
    *sample = (slipstream_poll_sample_t){now, sent, replies};
    if (!download || !last.at || now <= last.at || now - last.at > 3 * SLIPSTREAM_UPLOAD_SAMPLE_US ||
        sent < last.sent || replies == UINT64_MAX || replies < last.replies) return 0;
    uint64_t asked = sent - last.sent, answered = replies - last.replies;
    if (answered >= 4 && asked >= 8 && asked > answered && asked - answered >= (asked + 4) / 5) {
        /* Higher deficits need a little more spacing; retain ample
         * headroom above the observed successful response rate. */
        unsigned factor = asked >= 2 * answered ? 64 : 52;
        uint64_t gap = (now - last.at) * factor / 100 / answered;
        if (gap > 40000) gap = 40000;
        return previous ? (previous + gap) / 2 : gap;
    }
    return previous * 3 / 4;
}

static inline bool slipstream_poll_ready(const slipstream_share_t* share, uint64_t now, uint64_t last) {
    return !share || !share->poll_gap_us || now >= last + share->poll_gap_us;
}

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
    /* A recent responder gets first choice, not exclusive use. Never
     * remove an eligible path, resubmit data or interfere with a PTO. */
    if (now < share->quiet_until && interactive) return UINT64_MAX - 2;
    /* Break ties between responsive peers by least recent use. Avoid
     * repeatedly choosing path[0] just because it comes first. */
    if (interactive) {
        /* During uploads keep the existing choice between bulk and support.
         * On a download, prefer bulk over a less reliable support path. */
        if (!share->download) return (last >> 1) | (share->role == SS_INTERACTIVE ? 0 : (UINT64_C(1) << 63));
        unsigned tier = share->role == SS_INTERACTIVE ? 0 : share->role == SS_BULK ? 1 : 2;
        return ((uint64_t)tier << 62) | (last >> 2);
    }
    if (poll && !slipstream_poll_ready(share, now, last)) return UINT64_MAX - 1;
    unsigned weight = poll ? share->poll_weight : share->weight;
    if (!weight) return last;
    if (share->epoch != now / 100000 || sent < share->origin) {
        share->epoch = now / 100000;
        share->origin = sent;
    }
    uint64_t rank = (sent - share->origin) * 1024 / weight;
    return rank + 1;
}
#endif
