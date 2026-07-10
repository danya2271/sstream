#include "slipstream_cli.h"

#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>

int slipstream_cli_match_option(const char* arg, const char* long_name,
                                char short_name, const char** inline_value) {
    *inline_value = NULL;

    if (arg[0] == '-' && arg[1] == '-' && long_name != NULL) {
        const size_t name_len = strlen(long_name);
        if (strncmp(arg + 2, long_name, name_len) == 0) {
            if (arg[name_len + 2] == '\0') {
                return 1;
            }
            if (arg[name_len + 2] == '=') {
                *inline_value = arg + name_len + 3;
                return 1;
            }
        }
    }

    if (short_name != '\0' && arg[0] == '-' && arg[1] == short_name) {
        if (arg[2] == '\0') {
            return 1;
        }
        if (arg[2] == '=') {
            *inline_value = arg + 3;
            return 1;
        }
    }

    return 0;
}

bool slipstream_cli_parse_int(const char* value, int minimum, int maximum, int* result) {
    if (value == NULL || value[0] == '\0') {
        return false;
    }

    char* end = NULL;
    errno = 0;
    const long parsed = strtol(value, &end, 10);
    if (errno != 0 || *end != '\0' || parsed < minimum || parsed > maximum) {
        return false;
    }

    *result = (int)parsed;
    return true;
}

bool slipstream_cli_parse_bool(const char* value, bool* result) {
    if (value == NULL || strcasecmp(value, "true") == 0 ||
        strcasecmp(value, "yes") == 0 || strcmp(value, "1") == 0 ||
        strcasecmp(value, "on") == 0) {
        *result = true;
        return true;
    }
    if (strcasecmp(value, "false") == 0 || strcasecmp(value, "no") == 0 ||
        strcmp(value, "0") == 0 || strcasecmp(value, "off") == 0) {
        *result = false;
        return true;
    }
    return false;
}

static bool slipstream_cli_copy_host(const char* begin, size_t length,
                                     char* host, size_t host_size,
                                     const char** error) {
    if (length == 0) {
        *error = "empty host";
        return false;
    }
    if (length >= host_size) {
        *error = "address is too long";
        return false;
    }
    memcpy(host, begin, length);
    host[length] = '\0';
    return true;
}

bool slipstream_cli_parse_endpoint(const char* value, int default_port,
                                   char* host, size_t host_size, int* port,
                                   const char** error) {
    if (value == NULL || value[0] == '\0') {
        *error = "empty address";
        return false;
    }

    *port = default_port;
    if (value[0] == '[') {
        const char* closing = strchr(value + 1, ']');
        if (closing == NULL) {
            *error = "missing closing bracket for IPv6 address";
            return false;
        }
        if (!slipstream_cli_copy_host(value + 1, (size_t)(closing - value - 1),
                                      host, host_size, error)) {
            return false;
        }
        if (closing[1] == '\0') {
            return true;
        }
        if (closing[1] != ':') {
            *error = "unexpected characters after IPv6 address";
            return false;
        }
        if (!slipstream_cli_parse_int(closing + 2, 1, 65535, port)) {
            *error = "invalid port";
            return false;
        }
        return true;
    }

    const char* first_colon = strchr(value, ':');
    const char* last_colon = strrchr(value, ':');
    if (first_colon != NULL && first_colon == last_colon) {
        if (!slipstream_cli_copy_host(value, (size_t)(first_colon - value),
                                      host, host_size, error)) {
            return false;
        }
        if (!slipstream_cli_parse_int(first_colon + 1, 1, 65535, port)) {
            *error = "invalid port";
            return false;
        }
        return true;
    }

    return slipstream_cli_copy_host(value, strlen(value), host, host_size, error);
}

static socklen_t slipstream_cli_sockaddr_len(const struct sockaddr_storage* addr) {
    if (addr->ss_family == AF_INET) {
        return sizeof(struct sockaddr_in);
    }
    if (addr->ss_family == AF_INET6) {
        return sizeof(struct sockaddr_in6);
    }
    return sizeof(*addr);
}

const char* slipstream_cli_format_sockaddr(const struct sockaddr_storage* addr,
                                           char* buffer, size_t buffer_size) {
    char host[NI_MAXHOST];
    char service[NI_MAXSERV];
    const int ret = getnameinfo((const struct sockaddr*)addr,
                                slipstream_cli_sockaddr_len(addr),
                                host, sizeof(host), service, sizeof(service),
                                NI_NUMERICHOST | NI_NUMERICSERV);
    if (ret != 0) {
        snprintf(buffer, buffer_size, "unknown");
    } else if (addr->ss_family == AF_INET6) {
        snprintf(buffer, buffer_size, "[%s]:%s", host, service);
    } else {
        snprintf(buffer, buffer_size, "%s:%s", host, service);
    }
    return buffer;
}
