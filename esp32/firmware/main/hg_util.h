/* Small helpers shared by the raw-socket honeypot services. Portable C:
 * also built on a PC for the host tests. */
#pragma once

#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#else
#include <netinet/in.h>
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

uint32_t hg_now_ms(void);

/* Bounded string builder: never overflows, always NUL-terminated. */
typedef struct {
    char *buf;
    size_t cap;
    size_t len;
} hg_sb_t;

void hg_sb_init(hg_sb_t *sb, char *buf, size_t cap);
void hg_sb_putc(hg_sb_t *sb, char c);
void hg_sb_puts(hg_sb_t *sb, const char *text);
void hg_sb_putu(hg_sb_t *sb, unsigned value);

/* Append untrusted bytes as printable ASCII; everything else, and the
 * backslash, becomes \xNN. At most max_bytes are taken; "..." marks a cut. */
void hg_sb_put_escaped(hg_sb_t *sb, const uint8_t *data, size_t len,
                       size_t max_bytes);

typedef enum {
    HG_IO_OK,
    HG_IO_CLOSED,
    HG_IO_TIMEOUT
} hg_io_t;

void hg_set_timeout(int fd, int option, uint32_t ms);

/* Read exactly len bytes within budget_ms and before the session deadline
 * (session_start_ms + session_max_ms). */
hg_io_t hg_recv_exact(int fd, uint8_t *buf, size_t len, uint32_t budget_ms,
                      uint32_t session_start_ms, uint32_t session_max_ms);

bool hg_send_all(int fd, const uint8_t *buf, size_t len, uint32_t budget_ms);

/* Listening TCP socket on all interfaces, or -1. */
int hg_listen_tcp(uint16_t port, int backlog);

void hg_peer_ip(const struct sockaddr_in *peer, char *out, size_t out_size);
