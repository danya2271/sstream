#ifndef SLIPSTREAM_H
#define SLIPSTREAM_H
/* Header file for the picoquic sample project. 
 * It contains the definitions common to client and server */

#ifdef __cplusplus
extern "C" {
#endif

#define SLIPSTREAM_ALPN "picoquic_sample"
#define SLIPSTREAM_SNI "test.example.com"
#define SLIPSTREAM_QUERY_PACK_CONTROL "SSQP1"
#define SLIPSTREAM_ENERGY_POLICY_CONTROL "SSEP1"
#define SLIPSTREAM_CONNECTION_ID_LEN 4
#define SLIPSTREAM_MAX_RESOLVER_PATHS 6

#define SLIPSTREAM_NO_ERROR 0
#define SLIPSTREAM_INTERNAL_ERROR 0x101
#define SLIPSTREAM_FILE_CANCEL_ERROR 0x105

#define SLIPSTREAM_QLOG_DIR "./qlog";
#define SLIPSTREAM_SERVER_MTU_MAX 1190
#define SLIPSTREAM_SERVER_MTU_INITIAL 650
#define SLIPSTREAM_CLIENT_RESPONSE_MTU_MAX SLIPSTREAM_SERVER_MTU_MAX
#include <stdbool.h>

typedef enum {
    SLIPSTREAM_POWER_LOW_LATENCY = 0,
    SLIPSTREAM_POWER_BALANCED = 1,
    SLIPSTREAM_POWER_BATTERY_SAVING = 2,
    SLIPSTREAM_POWER_ADAPTIVE = 3,
} slipstream_power_profile_t;

typedef struct st_address_t {
    struct sockaddr_storage server_address;
    bool added;
} address_t;

int picoquic_slipstream_client(int listen_port, struct st_address_t* server_addresses, size_t server_address_count, const char* domain_name,
                               const char* cc_algo_id, bool gso, size_t keep_alive_interval,
                               slipstream_power_profile_t power_profile, bool metrics_enabled);

int picoquic_slipstream_server(int server_port, bool listen_ipv6, int mtu, const char* pem_cert, const char* pem_key,
                               struct sockaddr_storage* target_address, const char* domain_name,
                               const char* listen_ipv4);

#ifdef __cplusplus
}
#endif

#endif
