#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "hg_util.h"

uint32_t hg_now_ms(void)
{
    return (uint32_t)xTaskGetTickCount() * (uint32_t)portTICK_PERIOD_MS;
}

void hg_sb_init(hg_sb_t *sb, char *buf, size_t cap)
{
    sb->buf = buf;
    sb->cap = cap;
    sb->len = 0;
    buf[0] = '\0';
}

void hg_sb_putc(hg_sb_t *sb, char c)
{
    if (sb->len + 1 < sb->cap) {
        sb->buf[sb->len++] = c;
        sb->buf[sb->len] = '\0';
    }
}

void hg_sb_puts(hg_sb_t *sb, const char *text)
{
    while (*text != '\0') {
        hg_sb_putc(sb, *text++);
    }
}

void hg_sb_putu(hg_sb_t *sb, unsigned value)
{
    char digits[12];
    size_t n = 0;

    do {
        digits[n++] = (char)('0' + (value % 10U));
        value /= 10U;
    } while (value != 0U && n < sizeof(digits));

    while (n > 0) {
        hg_sb_putc(sb, digits[--n]);
    }
}

void hg_sb_put_escaped(hg_sb_t *sb, const uint8_t *data, size_t len,
                       size_t max_bytes)
{
    static const char hex[] = "0123456789abcdef";
    size_t n = len < max_bytes ? len : max_bytes;

    for (size_t i = 0; i < n; i++) {
        uint8_t c = data[i];

        if (c >= 0x20 && c <= 0x7e && c != '\\') {
            hg_sb_putc(sb, (char)c);
        } else {
            if (sb->len + 5 > sb->cap) {
                break;
            }
            hg_sb_putc(sb, '\\');
            hg_sb_putc(sb, 'x');
            hg_sb_putc(sb, hex[c >> 4]);
            hg_sb_putc(sb, hex[c & 0x0f]);
        }
    }

    if (len > n) {
        hg_sb_puts(sb, "...");
    }
}

void hg_set_timeout(int fd, int option, uint32_t ms)
{
    struct timeval tv;

    if (ms < 20) {
        ms = 20;    /* zero would mean "block forever" */
    }

    tv.tv_sec = (time_t)(ms / 1000U);
    tv.tv_usec = (suseconds_t)((ms % 1000U) * 1000U);
    setsockopt(fd, SOL_SOCKET, option, &tv, sizeof(tv));
}

hg_io_t hg_recv_exact(int fd, uint8_t *buf, size_t len, uint32_t budget_ms,
                      uint32_t session_start_ms, uint32_t session_max_ms)
{
    uint32_t start = hg_now_ms();
    size_t got = 0;

    while (got < len) {
        uint32_t now = hg_now_ms();
        uint32_t used = (uint32_t)(now - start);
        uint32_t left = used >= budget_ms ? 0 : budget_ms - used;
        uint32_t session_used = (uint32_t)(now - session_start_ms);
        uint32_t cap = session_used >= session_max_ms
                           ? 0 : session_max_ms - session_used;

        if (cap < left) {
            left = cap;
        }

        if (left == 0) {
            return HG_IO_TIMEOUT;
        }

        hg_set_timeout(fd, SO_RCVTIMEO, left);

        int n = (int)recv(fd, buf + got, len - got, 0);

        if (n == 0) {
            return HG_IO_CLOSED;
        }

        if (n < 0) {
            return (errno == EAGAIN || errno == EWOULDBLOCK)
                       ? HG_IO_TIMEOUT : HG_IO_CLOSED;
        }

        got += (size_t)n;
    }

    return HG_IO_OK;
}

bool hg_send_all(int fd, const uint8_t *buf, size_t len, uint32_t budget_ms)
{
    uint32_t start = hg_now_ms();
    size_t sent = 0;

    while (sent < len) {
        uint32_t used = (uint32_t)(hg_now_ms() - start);

        if (used >= budget_ms) {
            return false;
        }

        hg_set_timeout(fd, SO_SNDTIMEO, budget_ms - used);

        int n = (int)send(fd, buf + sent, len - sent, 0);

        if (n <= 0) {
            return false;
        }

        sent += (size_t)n;
    }

    return true;
}

int hg_listen_tcp(uint16_t port, int backlog)
{
    int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);

    if (fd < 0) {
        return -1;
    }

    int yes = 1;

    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr;

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(fd, backlog) != 0) {
        close(fd);
        return -1;
    }

    return fd;
}

void hg_peer_ip(const struct sockaddr_in *peer, char *out, size_t out_size)
{
    if (inet_ntop(AF_INET, &peer->sin_addr, out, (socklen_t)out_size) == NULL) {
        hg_sb_t sb;

        hg_sb_init(&sb, out, out_size);
        hg_sb_puts(&sb, "0.0.0.0");
    }
}
