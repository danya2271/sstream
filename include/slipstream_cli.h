#ifndef SLIPSTREAM_CLI_H
#define SLIPSTREAM_CLI_H

#include <stdbool.h>
#include <stddef.h>

struct sockaddr_storage;

int slipstream_cli_match_option(const char* arg, const char* long_name,
                                char short_name, const char** inline_value);
bool slipstream_cli_parse_int(const char* value, int minimum, int maximum, int* result);
bool slipstream_cli_parse_bool(const char* value, bool* result);
bool slipstream_cli_parse_endpoint(const char* value, int default_port,
                                   char* host, size_t host_size, int* port,
                                   const char** error);
const char* slipstream_cli_format_sockaddr(const struct sockaddr_storage* addr,
                                           char* buffer, size_t buffer_size);

#endif
