#include "slipstream_inline_dots.h"

size_t slipstream_inline_dotify_label_max(char * __restrict__ buf, size_t buflen, size_t len, size_t label_max) {
    if (len == 0) { // If there's nothing to do, we do nothing. Efficient, right?
        if (buflen > 0) buf[0] = '\0';
        return 0;
    }
    if (label_max == 0) {
        return (size_t)-1;
    }

    size_t dots = (len - 1) / label_max;
    size_t new_len = len + dots;

    if (new_len + 1 > buflen) {
        return (size_t)-1;              // Err -> .h? Meh.
    }

    buf[new_len] = '\0';

    /* Moving backwards keeps unread input intact. Each source byte shifts by
     * the number of complete labels before it. */
    for (size_t i = len; i > 0; i--) {
        const size_t src = i - 1;
        const size_t dst = src + src / label_max;
        buf[dst] = buf[src];
    }
    for (size_t i = 1; i <= dots; i++) {
        buf[i * (label_max + 1) - 1] = '.';
    }

    return new_len;
}

size_t slipstream_inline_dotify(char * __restrict__ buf, size_t buflen, size_t len) {
    return slipstream_inline_dotify_label_max(buf, buflen, len, SLIPSTREAM_DNS_ENCODED_LABEL_MAX);
}

size_t slipstream_inline_undotify(char * __restrict__ buf, size_t len) {
    char *reader = buf;
    char *writer = buf;

    for (size_t i = 0; i < len; ++i) {
        char c = *reader++;
        if (c != '.')
            *writer++ = c;              // Filter out the noise. Only the good stuff.
    }

    *writer = '\0';                     // Rewind the tape. The future is clean.
    return (size_t)(writer - buf);
}
