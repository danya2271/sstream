#include <limits.h>
#include <netdb.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <picosocks.h>

#include "slipstream.h"
#include "slipstream_cli.h"

static void server_usage(const char* program) {
    printf("slipstream-server - A high-performance covert channel over DNS (server)\n\n"
           "Usage: %s [options]\n"
           "  -l, --dns-listen-port PORT       DNS listen port (default: 53)\n"
           "      --dns-listen-ipv4 ADDRESS    Bind UDP only to this local IPv4 address\n"
           "  -m, --mtu BYTES                  Maximum tunnel MTU\n"
           "  -a, --target-address ADDRESS     Target address (default: 127.0.0.1:5201)\n"
           "  -c, --cert PATH                  Certificate (default: certs/cert.pem)\n"
           "  -6, --dns-listen-ipv6[=BOOL]     Listen over IPv6 (default: false)\n"
           "  -k, --key PATH                   Private key (default: certs/key.pem)\n"
           "  -d, --domain DOMAIN              Tunnel domain (required)\n"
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
    fprintf(stderr, "Server error: Missing value for %s\n", option);
    return NULL;
}

int main(int argc, char** argv) {
    int listen_port = 53;
    int mtu = SLIPSTREAM_SERVER_MTU_MAX;
    const char* target = "127.0.0.1:5201";
    const char* cert = "certs/cert.pem";
    const char* key = "certs/key.pem";
    const char* domain = NULL;
    bool listen_ipv6 = false;
    const char* listen_ipv4 = NULL;

    for (int i = 1; i < argc; i++) {
        const char* value = NULL;
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            server_usage(argv[0]);
            return 0;
        }
        if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            puts("slipstream-server 0.1");
            return 0;
        }
        if (slipstream_cli_match_option(argv[i], "dns-listen-port", 'l', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL || !slipstream_cli_parse_int(value, 1, 65535, &listen_port)) {
                fprintf(stderr, "Server error: Invalid listen port\n");
                return 1;
            }
        } else if (slipstream_cli_match_option(argv[i], "dns-listen-ipv4", '\0', &value)) {
            listen_ipv4 = required_value(argc, argv, &i, value, argv[i]);
            if (listen_ipv4 == NULL) return 1;
        } else if (slipstream_cli_match_option(argv[i], "mtu", 'm', &value)) {
            value = required_value(argc, argv, &i, value, argv[i]);
            if (value == NULL || !slipstream_cli_parse_int(value, 1, INT_MAX, &mtu)) {
                fprintf(stderr, "Server error: Invalid MTU\n");
                return 1;
            }
        } else if (slipstream_cli_match_option(argv[i], "target-address", 'a', &value)) {
            target = required_value(argc, argv, &i, value, argv[i]);
            if (target == NULL) return 1;
        } else if (slipstream_cli_match_option(argv[i], "cert", 'c', &value)) {
            cert = required_value(argc, argv, &i, value, argv[i]);
            if (cert == NULL) return 1;
        } else if (slipstream_cli_match_option(argv[i], "key", 'k', &value)) {
            key = required_value(argc, argv, &i, value, argv[i]);
            if (key == NULL) return 1;
        } else if (slipstream_cli_match_option(argv[i], "domain", 'd', &value)) {
            domain = required_value(argc, argv, &i, value, argv[i]);
            if (domain == NULL) return 1;
        } else if (slipstream_cli_match_option(argv[i], "dns-listen-ipv6", '6', &value)) {
            if (!slipstream_cli_parse_bool(value, &listen_ipv6)) {
                fprintf(stderr, "Server error: Invalid IPv6 listen value\n");
                return 1;
            }
        } else {
            fprintf(stderr, "Server error: Unknown option '%s'\n", argv[i]);
            server_usage(argv[0]);
            return 1;
        }
    }

    if (domain == NULL || domain[0] == '\0') {
        fprintf(stderr, "Server error: Missing required --domain option\n");
        return 1;
    }

#ifdef _WINDOWS
    WSADATA wsa_data = {0};
    if (WSAStartup(MAKEWORD(2, 2), &wsa_data) != 0) {
        fprintf(stderr, "Server error: WSAStartup failed\n");
        return 1;
    }
#endif

    setbuf(stdout, NULL);
    setbuf(stderr, NULL);

    char host[NI_MAXHOST];
    char formatted[NI_MAXHOST + NI_MAXSERV + 8];
    int port = 5201;
    const char* error = NULL;
    if (!slipstream_cli_parse_endpoint(target, 5201, host, sizeof(host), &port, &error)) {
        fprintf(stderr, "Invalid target address '%s': %s\n", target, error);
        return 1;
    }

    struct sockaddr_storage target_address = {0};
    int is_name = 0;
    if (picoquic_get_server_address(host, port, &target_address, &is_name) != 0) {
        fprintf(stderr, "Cannot resolve target address '%s' port %d\n", host, port);
        return 1;
    }
    fprintf(stderr, "Server target: %s -> %s\n", target,
            slipstream_cli_format_sockaddr(&target_address, formatted, sizeof(formatted)));

    const int exit_code = picoquic_slipstream_server(
        listen_port, listen_ipv6, mtu, cert, key,
        &target_address, domain, listen_ipv4);

#ifdef _WINDOWS
    WSACleanup();
#endif
    return exit_code;
}
