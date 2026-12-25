#include <limits.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <picosocks.h>

#include "slipstream.h"
#include "slipstream_cli.h"

static void client_usage(const char* program) {
    printf("slipstream-client - A high-performance covert channel over DNS (client)\n\n"
           "Usage: %s [options]\n"
           "  -l, --tcp-listen-port PORT       Listen port (default: 5201)\n"
           "  -r, --resolver ADDRESS           Resolver address; may be repeated (required)\n"
           "  -c, --congestion-control NAME    bbr or dcubic (default: dcubic)\n"
           "  -g, --gso[=BOOL]                 Enable GSO (default: false)\n"
           "  -d, --domain DOMAIN              Tunnel domain (required)\n"
           "  -t, --keep-alive-interval N      Keep-alive interval in ms (profile default; 0 disables)\n"
           "  -p, --power-profile NAME         adaptive (default), low-latency, balanced, or battery-saving\n"
           "      --metrics                    Print opt-in energy counters on exit\n"
           "  -h, --help                       Show this help\n"
           "  -v, --version                    Show version\n", program);
}

static const char* required_value(int argc, char** argv, int* index,
                                  const char* inline_value, const char* option) {
    if (inline_value != NULL && inline_value[0] != '\0') {
        return inline_value;
    }
    if (*index + 1 < argc) {
        (*index)++;
        return argv[*index];
    }
    fprintf(stderr, "Client error: Missing value for %s\n", option);
    return NULL;
}

int main(int argc, char** argv) {
    int listen_port = 5201;
    int keep_alive_interval = 0;
    bool keep_alive_explicit = false;
    bool metrics_enabled = false;
    slipstream_power_profile_t power_profile = SLIPSTREAM_POWER_ADAPTIVE;
    const char* congestion_control = "dcubic";
    const char* domain = NULL;
    bool gso = false;
    const char** resolvers = calloc((size_t)argc, sizeof(*resolvers));
    if (resolvers == NULL) {
        fprintf(stderr, "Client error: Out of memory\n");
        return 1;
    }
    size_t resolver_count = 0;

    for (int i = 1; i < argc; i++) {
        const char* value = NULL;
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            client_usage(argv[0]);
            free(resolvers);
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            puts("slipstream-client 0.1");
            free(resolvers);
            return 0;
        }
        if (slipstream_cli_match_option(argv[i], "tcp-listen-port", 'l', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL || !slipstream_cli_parse_int(value, 1, 65535, &listen_port)) {
                fprintf(stderr, "Client error: Invalid listen port\n");
                free(resolvers);
                return 1;
            }
        } else if (slipstream_cli_match_option(argv[i], "resolver", 'r', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL) {
                free(resolvers);
                return 1;
            }
            resolvers[resolver_count++] = value;
        } else if (slipstream_cli_match_option(argv[i], "congestion-control", 'c', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL) {
                free(resolvers);
                return 1;
            }
            if (strcmp(value, "dcubic") != 0 && strcmp(value, "bbr") != 0) {
                fprintf(stderr, "Invalid congestion control: %s\n", value);
                free(resolvers);
                return 1;
            }
            congestion_control = value;
        } else if (slipstream_cli_match_option(argv[i], "domain", 'd', &value)) {
            domain = required_value(argc, argv, &i, value, argv[i]);
            if (domain == NULL) {
                free(resolvers);
                return 1;
            }
        } else if (slipstream_cli_match_option(argv[i], "keep-alive-interval", 't', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL || !slipstream_cli_parse_int(value, 0, INT_MAX, &keep_alive_interval)) {
                fprintf(stderr, "Client error: Invalid keep-alive interval\n");
                free(resolvers);
                return 1;
            }
            keep_alive_explicit = true;
        } else if (slipstream_cli_match_option(argv[i], "power-profile", 'p', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL) {
                free(resolvers);
                return 1;
            }
            if (strcmp(value, "adaptive") == 0) {
                power_profile = SLIPSTREAM_POWER_ADAPTIVE;
            } else if (strcmp(value, "low-latency") == 0) {
                power_profile = SLIPSTREAM_POWER_LOW_LATENCY;
            } else if (strcmp(value, "balanced") == 0) {
                power_profile = SLIPSTREAM_POWER_BALANCED;
            } else if (strcmp(value, "battery-saving") == 0) {
                power_profile = SLIPSTREAM_POWER_BATTERY_SAVING;
            } else {
                fprintf(stderr, "Client error: Invalid power profile: %s\n", value);
                free(resolvers);
                return 1;
            }
        } else if (strcmp(argv[i], "--metrics") == 0) {
            metrics_enabled = true;
        } else if (slipstream_cli_match_option(argv[i], "gso", 'g', &value)) {
            if (!slipstream_cli_parse_bool(value, &gso)) {
                fprintf(stderr, "Client error: Invalid GSO value\n");
                free(resolvers);
                return 1;
            }
        } else {
            fprintf(stderr, "Client error: Unknown option '%s'\n", argv[i]);
            client_usage(argv[0]);
            free(resolvers);
            return 1;
        }
    }

    if (domain == NULL || domain[0] == '\0') {
        fprintf(stderr, "Client error: Missing required --domain option\n");
        free(resolvers);
        return 1;
    }
    if (resolver_count == 0) {
        fprintf(stderr, "Client error: Missing required --resolver option (at least one required)\n");
        free(resolvers);
        return 1;
    }

    if (!keep_alive_explicit) {
        keep_alive_interval = power_profile == SLIPSTREAM_POWER_LOW_LATENCY ? 400 :
            (power_profile == SLIPSTREAM_POWER_BATTERY_SAVING ? 0 :
             power_profile == SLIPSTREAM_POWER_ADAPTIVE ? 5000 : 1000);
    }

#ifdef _WINDOWS
    WSADATA wsa_data = {0};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "Client error: WSAStartup failed\n");
        free(resolvers);
        return 1;
    }
#endif

    setbuf(stdout, NULL);
    setbuf(stderr, NULL);

    struct st_address_t* addresses = calloc(resolver_count, sizeof(*addresses));
    if (addresses == NULL) {
        fprintf(stderr, "Client error: Out of memory\n");
        free(resolvers);
        return 1;
    }

    bool ipv4 = false;
    bool ipv6 = false;
    for (size_t i = 0; i < resolver_count; i++) {
        char host[NI_MAXHOST];
        char formatted[NI_MAXHOST + NI_MAXSERV + 8];
        int port = 53;
        const char* error = NULL;
        if (!slipstream_cli_parse_endpoint(resolvers[i], 53, host, sizeof(host), &port, &error)) {
            fprintf(stderr, "Invalid resolver address '%s': %s\n", resolvers[i], error);
            free(addresses);
            free(resolvers);
            return 1;
        }

        int is_name = 0;
        if (picoquic_get_server_address(host, port, &addresses[i].server_address, &is_name) != 0) {
            fprintf(stderr, "Cannot resolve resolver address '%s' port %d\n", host, port);
            free(addresses);
            free(resolvers);
            return 1;
        }
        if (addresses[i].server_address.ss_family == AF_INET) {
            ipv4 = true;
        } else if (addresses[i].server_address.ss_family == AF_INET6) {
            ipv6 = true;
        } else {
            fprintf(stderr, "Resolver address has unsupported address family: %s\n", resolvers[i]);
            free(addresses);
            free(resolvers);
            return 1;
        }
        fprintf(stderr, "Client resolver: %s -> %s\n", resolvers[i],
                slipstream_cli_format_sockaddr(&addresses[i].server_address,
                                               formatted, sizeof(formatted)));
    }

    free(resolvers);
    if (ipv4 && ipv6) {
        fprintf(stderr, "Cannot mix IPv4 and IPv6 resolver addresses\n");
        free(addresses);
        return 1;
    }

    const int exit_code = picoquic_slipstream_client(
        listen_port, addresses, resolver_count, domain,
        congestion_control, gso, (size_t)keep_alive_interval, power_profile, metrics_enabled);
    free(addresses);

#ifdef _WINDOWS
    WSACleanup();
#endif
    return exit_code;
}
