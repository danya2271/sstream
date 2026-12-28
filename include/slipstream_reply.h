#ifndef SLIPSTREAM_REPLY_H
#define SLIPSTREAM_REPLY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SS_REPLY_BASE 850u
#define SS_REPLY_MAX 1080u

/* One instance per validated path. A larger budget first admits only a
 * QUIC PMTU probe. Data can grow only after its ACK advances send_mtu. */
typedef struct {
    uint64_t at, sent, delivered, lost, retry_at, deadline, baseline, settle_until;
    uint64_t progress_at, progress_sent, progress_bytes;
    size_t accepted, probe;
    bool testing;
} slipstream_reply_t;

static inline void slipstream_reply_reset(slipstream_reply_t* r, uint64_t now, size_t limit) {
    *r = (slipstream_reply_t){ .accepted = limit, .retry_at = now + 30000000 };
}

static inline size_t slipstream_reply_budget(slipstream_reply_t* r, uint64_t now,
        uint64_t sent, uint64_t delivered, uint64_t lost, size_t mtu, size_t tried,
        size_t room, size_t maximum, uint64_t rtt, bool busy) {
    if (!r->accepted) r->accepted = SS_REPLY_BASE;
    if (mtu < SS_REPLY_BASE || maximum <= SS_REPLY_BASE) {
        if (r->probe || r->accepted > SS_REPLY_BASE) slipstream_reply_reset(r, now, SS_REPLY_BASE);
        r->at = 0;
        return SS_REPLY_BASE;
    }
    /* Do not wait for a PTO if a formerly working size goes dark. Require
     * continuing traffic: a first packet after idle is not a black hole. */
    if (mtu > SS_REPLY_BASE && (r->testing || r->accepted > SS_REPLY_BASE)) {
        if (!r->progress_at || delivered != r->progress_bytes || sent < r->progress_sent) {
            r->progress_at = now;
            r->progress_sent = sent;
            r->progress_bytes = delivered;
        } else if (sent - r->progress_sent >= 4 && now >= r->progress_at + 125000 &&
                   now >= r->progress_at + rtt * 5 / 4) {
            slipstream_reply_reset(r, now, SS_REPLY_BASE);
            return SS_REPLY_BASE;
        }
    }
    if (r->probe && !r->testing) {
        if (now >= r->deadline || tried >= r->probe) {
            slipstream_reply_reset(r, now, r->accepted);
        } else if (mtu == r->probe) {
            r->testing = true;
            r->at = 0;
            /* Exclude ACKs from the previous step, including the probe. */
            r->settle_until = now + (rtt < 300000 ? rtt : 300000);
            r->deadline = now + 2500000;
        } else {
            return room >= r->probe ? r->probe : r->accepted;
        }
    }
    if (r->testing && (now >= r->deadline || mtu < r->probe))
        slipstream_reply_reset(r, now, r->accepted);
    if (r->testing && now < r->settle_until) return r->probe;
    if (now < r->retry_at) return r->accepted;
    if (!r->at || now < r->at || sent < r->sent || delivered < r->delivered || lost < r->lost) {
        r->at = now;
        r->sent = sent;
        r->delivered = delivered;
        r->lost = lost;
    }
    uint64_t dt = now - r->at;
    uint64_t packets = sent - r->sent, bytes = delivered - r->delivered, missing = lost - r->lost;
    if (dt >= 600000 && (packets >= 16 || dt >= 1200000)) {
        /* A delayed ACK batch can move several packets across the boundary.
         * Extend one short trial rather than committing a marginal sample. */
        uint64_t rate = bytes * 1000000 / dt;
        if (r->testing && dt < 1200000 && rate * 100 < r->baseline * 102 &&
            bytes >= packets * 500 && missing * 16 <= packets) return r->probe;
        r->at = now;
        r->sent = sent;
        r->delivered = delivered;
        r->lost = lost;
        bool useful = dt <= 1800000 && packets >= 12 && bytes >= packets * 550 &&
            missing * 16 <= packets && !busy;
        if (r->testing) {
            if (!useful || rate * 100 < r->baseline * 102) {
                slipstream_reply_reset(r, now, r->accepted);
                return r->accepted;
            }
            r->accepted = r->probe;
            r->probe = 0;
            r->testing = false;
        }
        if (useful && r->accepted < maximum && mtu == r->accepted &&
            (!tried || (r->retry_at && tried >= SS_REPLY_BASE))) {
            size_t next = mtu < 930 ? 930 : mtu < 1000 ? 1000 : SS_REPLY_MAX;
            if (next > maximum) next = maximum;
            if (room >= next) {
                r->probe = next;
                r->deadline = now + 1800000;
                r->baseline = rate;
            }
        }
    }
    return r->probe && room >= r->probe ? r->probe : r->accepted;
}
#endif
