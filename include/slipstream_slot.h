#ifndef SLIPSTREAM_SLOT
#define SLIPSTREAM_SLOT

#include <stdbool.h>
#include "SPCDNS/src/dns.h"
#include "picoquic.h"

#define SLIPSTREAM_DNS_QUERY_DECODE_BUFFER_SIZE 1024

typedef struct st_slot_t {
    dns_decoded_t dns_decoded[SLIPSTREAM_DNS_QUERY_DECODE_BUFFER_SIZE / sizeof(dns_decoded_t)];
    struct sockaddr_storage peer_addr;
    struct sockaddr_storage local_addr;
    picoquic_cnx_t* cnx;
    uint16_t error;
    uint16_t response_payload_limit;
    uint64_t unique_path_id;
    bool dns_nodata;
} slot_t;

#endif // SLIPSTREAM_SLOT
