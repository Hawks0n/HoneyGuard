/*
 * HONEYGUARD Telnet honeypot (TCP 23).
 *
 * A decoy login and a decoy prompt. Every reply is a fixed string or an
 * escaped echo of what the client typed. There is no shell, no command
 * table and no file system behind it: input is only copied, escaped and
 * reported.
 *
 * Session:
 *   login: / Password:   up to TELNET_MAX_LOGINS attempts, each reported.
 *   With HONEYGUARD_TELNET_FAKE_SHELL the second attempt is "accepted" and
 *   a "# " prompt follows; each command line is reported and answered with
 *   "sh: <word>: not found". Without it every attempt is rejected.
 *
 * Limits: TELNET_MAX_CLIENTS concurrent clients (others are refused),
 * 128-character lines, idle and total-session deadlines, capped events per
 * session.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include "esp_err.h"
#include "esp_log.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "honeyguard_config.h"
#include "honeyguard_report.h"
#include "hg_util.h"
#include "telnet_honeypot.h"

#ifndef TELNET_HONEYPOT_PORT
#define TELNET_HONEYPOT_PORT 23
#endif

#define TELNET_MAX_CLIENTS       2
#define TELNET_LISTEN_STACK      3072
#define TELNET_CLIENT_STACK      4096
#define TELNET_TASK_PRIORITY     5

#define TELNET_LINE_MAX          128
#define TELNET_DISCARD_MAX       512    /* bytes skipped on an overlong line */
#ifndef TELNET_IDLE_MS
#define TELNET_IDLE_MS           15000
#endif
#ifndef TELNET_SESSION_MS
#define TELNET_SESSION_MS        60000
#endif
#define TELNET_SEND_MS           2000

#define TELNET_MAX_LOGINS        3
#define TELNET_MAX_BLANK_LINES   6
#define TELNET_MAX_COMMANDS      8
#define TELNET_EVENTS_PER_SESSION 10

/* Telnet protocol bytes. */
#define IAC   255
#define DONT  254
#define DO    253
#define WONT  252
#define WILL  251
#define SB    250
#define SE    240
#define OPT_ECHO 1

static const char *TAG = "HG_TELNET";

typedef struct {
    volatile bool in_use;
    int fd;
    char ip[INET_ADDRSTRLEN];
    uint32_t start_ms;
    int events;
    bool skip_lf;                       /* swallow LF / NUL after a CR */
    uint8_t user[TELNET_LINE_MAX];
    uint8_t line[TELNET_LINE_MAX];
    char payload[320];
} telnet_client_t;

static telnet_client_t s_clients[TELNET_MAX_CLIENTS];

typedef enum {
    LINE_OK,
    LINE_TOO_LONG,
    LINE_CLOSED,
    LINE_TIMEOUT
} line_result_t;

static bool send_text(telnet_client_t *c, const char *text)
{
    return hg_send_all(c->fd, (const uint8_t *)text, strlen(text),
                       TELNET_SEND_MS);
}

static bool send_bytes(telnet_client_t *c, const uint8_t *bytes, size_t len)
{
    return hg_send_all(c->fd, bytes, len, TELNET_SEND_MS);
}

static void emit(telnet_client_t *c, const char *endpoint, const char *method)
{
    if (c->events >= TELNET_EVENTS_PER_SESSION) {
        return;
    }

    c->events++;
    ESP_LOGW(TAG, "%s from %s", method, c->ip);
    honeyguard_report_event(c->ip, "TELNET", "telnet", endpoint, method,
                            c->payload);
}

static hg_io_t read_byte(telnet_client_t *c, uint8_t *out)
{
    return hg_recv_exact(c->fd, out, 1, TELNET_IDLE_MS, c->start_ms,
                         TELNET_SESSION_MS);
}

/*
 * Read one line of at most TELNET_LINE_MAX bytes into buf. Telnet option
 * negotiation is consumed and ignored; backspace edits the line. A longer
 * line is cut and the rest discarded up to TELNET_DISCARD_MAX bytes.
 */
static line_result_t read_line(telnet_client_t *c, uint8_t *buf, size_t *len)
{
    size_t n = 0;
    size_t discarded = 0;
    bool too_long = false;

    *len = 0;

    for (;;) {
        uint8_t b;
        hg_io_t io = read_byte(c, &b);

        if (io != HG_IO_OK) {
            *len = n;
            return io == HG_IO_CLOSED ? LINE_CLOSED : LINE_TIMEOUT;
        }

        if (c->skip_lf) {
            c->skip_lf = false;
            if (b == '\n' || b == '\0') {
                continue;
            }
        }

        if (b == IAC) {
            uint8_t cmd;

            io = read_byte(c, &cmd);
            if (io != HG_IO_OK) {
                *len = n;
                return io == HG_IO_CLOSED ? LINE_CLOSED : LINE_TIMEOUT;
            }

            if (cmd == IAC) {
                b = IAC;                /* escaped literal 0xFF: keep as data */
            } else {
                if (cmd >= WILL && cmd <= DONT) {
                    uint8_t option;

                    io = read_byte(c, &option);
                } else if (cmd == SB) {
                    /* Skip a sub-negotiation up to IAC SE, bounded. */
                    uint8_t prev = 0, cur = 0;

                    for (int i = 0; i < 64; i++) {
                        io = read_byte(c, &cur);
                        if (io != HG_IO_OK || (prev == IAC && cur == SE)) {
                            break;
                        }
                        prev = cur;
                    }
                }

                if (io != HG_IO_OK) {
                    *len = n;
                    return io == HG_IO_CLOSED ? LINE_CLOSED : LINE_TIMEOUT;
                }
                continue;
            }
        }

        if (b == '\r' || b == '\n') {
            c->skip_lf = (b == '\r');
            *len = n;
            return too_long ? LINE_TOO_LONG : LINE_OK;
        }

        if (b == 0x08 || b == 0x7f) {
            if (n > 0 && !too_long) {
                n--;
            }
            continue;
        }

        if (n < TELNET_LINE_MAX) {
            buf[n++] = b;
        } else {
            too_long = true;
            if (++discarded > TELNET_DISCARD_MAX) {
                *len = n;
                return LINE_TOO_LONG;
            }
        }
    }
}

static void report_line_problem(telnet_client_t *c, const char *stage,
                                const uint8_t *buf, size_t len)
{
    hg_sb_t sb;

    hg_sb_init(&sb, c->payload, sizeof(c->payload));
    hg_sb_puts(&sb, "reason=line_too_long&stage=");
    hg_sb_puts(&sb, stage);
    hg_sb_puts(&sb, "&data=");
    hg_sb_put_escaped(&sb, buf, len, TELNET_LINE_MAX);
    emit(c, "telnet/violation", "MALFORMED");
}

/* Returns true if the decoy prompt should follow. */
static bool login_phase(telnet_client_t *c)
{
    static const uint8_t echo_off[] = {IAC, WILL, OPT_ECHO};
    static const uint8_t echo_on[] = {IAC, WONT, OPT_ECHO};
    int attempts = 0;
    int blanks = 0;

    if (!send_text(c, "\r\n")) {
        return false;
    }

    while (attempts < TELNET_MAX_LOGINS) {
        size_t user_len = 0;
        size_t pass_len = 0;
        line_result_t r;

        if (!send_text(c, "login: ")) {
            return false;
        }

        r = read_line(c, c->user, &user_len);

        if (r == LINE_TOO_LONG) {
            report_line_problem(c, "username", c->user, user_len);
            return false;
        }

        if (r != LINE_OK) {
            if (attempts == 0) {
                hg_sb_t sb;

                hg_sb_init(&sb, c->payload, sizeof(c->payload));
                hg_sb_puts(&sb, "reason=no_login");
                emit(c, "telnet/connection", "TCP");
            }
            return false;
        }

        if (user_len == 0) {
            if (++blanks > TELNET_MAX_BLANK_LINES) {
                return false;
            }
            continue;
        }

        if (!send_bytes(c, echo_off, sizeof(echo_off)) ||
            !send_text(c, "Password: ")) {
            return false;
        }

        r = read_line(c, c->line, &pass_len);

        send_bytes(c, echo_on, sizeof(echo_on));
        send_text(c, "\r\n");

        if (r == LINE_TOO_LONG) {
            report_line_problem(c, "password", c->user, user_len);
            return false;
        }

        attempts++;

        bool have_password = (r == LINE_OK);
        bool accepted = HONEYGUARD_TELNET_FAKE_SHELL && have_password &&
                        attempts >= 2;
        hg_sb_t sb;

        hg_sb_init(&sb, c->payload, sizeof(c->payload));
        hg_sb_puts(&sb, "attempt=");
        hg_sb_putu(&sb, (unsigned)attempts);
        hg_sb_puts(&sb, "&result=");
        hg_sb_puts(&sb, !have_password ? "abandoned"
                                       : accepted ? "accepted" : "rejected");
        hg_sb_puts(&sb, "&username=");
        hg_sb_put_escaped(&sb, c->user, user_len, TELNET_LINE_MAX);

        if (have_password) {
#if HONEYGUARD_CAPTURE_PASSWORDS
            hg_sb_puts(&sb, "&password=");
            hg_sb_put_escaped(&sb, c->line, pass_len, TELNET_LINE_MAX);
#else
            hg_sb_puts(&sb, "&password_len=");
            hg_sb_putu(&sb, (unsigned)pass_len);
#endif
        }

        memset(c->line, 0, sizeof(c->line));    /* do not keep the password */
        emit(c, "telnet/login", "LOGIN");

        if (!have_password) {
            return false;
        }

        if (accepted) {
            return true;
        }

        if (!send_text(c, "Login incorrect\r\n")) {
            return false;
        }
    }

    return false;
}

static void shell_phase(telnet_client_t *c)
{
    int commands = 0;
    int blanks = 0;

    if (!send_text(c, "\r\nWelcome\r\n# ")) {
        return;
    }

    while (commands < TELNET_MAX_COMMANDS) {
        size_t len = 0;
        line_result_t r = read_line(c, c->line, &len);

        if (r == LINE_TOO_LONG) {
            report_line_problem(c, "command", c->line, len);
            return;
        }

        if (r != LINE_OK) {
            return;
        }

        if (len == 0) {
            if (++blanks > TELNET_MAX_BLANK_LINES || !send_text(c, "# ")) {
                return;
            }
            continue;
        }

        commands++;

        hg_sb_t sb;

        hg_sb_init(&sb, c->payload, sizeof(c->payload));
        hg_sb_put_escaped(&sb, c->line, len, TELNET_LINE_MAX);
        emit(c, "telnet/command", "COMMAND");

        if ((len == 4 && memcmp(c->line, "exit", 4) == 0) ||
            (len == 4 && memcmp(c->line, "quit", 4) == 0) ||
            (len == 6 && memcmp(c->line, "logout", 6) == 0)) {
            return;
        }

        /* Fixed reply naming only the first word, escaped. No lookup,
         * no execution. */
        size_t word = 0;

        while (word < len && word < 24 && c->line[word] != ' ') {
            word++;
        }

        char reply[160];

        hg_sb_init(&sb, reply, sizeof(reply));
        hg_sb_puts(&sb, "sh: ");
        hg_sb_put_escaped(&sb, c->line, word, 24);
        hg_sb_puts(&sb, ": not found\r\n# ");

        if (!send_text(c, reply)) {
            return;
        }
    }
}

static void client_task(void *arg)
{
    telnet_client_t *c = (telnet_client_t *)arg;

    ESP_LOGI(TAG, "Connection from %s", c->ip);

    if (login_phase(c)) {
        shell_phase(c);
    }

    shutdown(c->fd, SHUT_RDWR);
    close(c->fd);
    memset(c->user, 0, sizeof(c->user));
    memset(c->line, 0, sizeof(c->line));
    c->in_use = false;

    vTaskDelete(NULL);
}

static void listen_task(void *arg)
{
    int listen_fd = (int)(intptr_t)arg;

    for (;;) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);

        memset(&peer, 0, sizeof(peer));

        int fd = accept(listen_fd, (struct sockaddr *)&peer, &peer_len);

        if (fd < 0) {
            ESP_LOGW(TAG, "accept failed: errno %d", errno);
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }

        telnet_client_t *slot = NULL;

        for (int i = 0; i < TELNET_MAX_CLIENTS; i++) {
            if (!s_clients[i].in_use) {
                slot = &s_clients[i];
                break;
            }
        }

        if (slot == NULL) {
            /* At capacity: refuse rather than queue unbounded work. */
            static const char busy[] = "\r\nToo many connections\r\n";

            hg_send_all(fd, (const uint8_t *)busy, sizeof(busy) - 1, 500);
            close(fd);
            continue;
        }

        slot->fd = fd;
        slot->start_ms = hg_now_ms();
        slot->events = 0;
        slot->skip_lf = false;
        hg_peer_ip(&peer, slot->ip, sizeof(slot->ip));
        slot->in_use = true;

        if (xTaskCreate(client_task, "telnet_client", TELNET_CLIENT_STACK,
                        slot, TELNET_TASK_PRIORITY, NULL) != pdPASS) {
            ESP_LOGE(TAG, "client task creation failed");
            close(fd);
            slot->in_use = false;
        }
    }
}

esp_err_t telnet_honeypot_start(void)
{
    int fd = hg_listen_tcp(TELNET_HONEYPOT_PORT, TELNET_MAX_CLIENTS);

    if (fd < 0) {
        ESP_LOGE(TAG, "listen on %d failed: errno %d",
                 TELNET_HONEYPOT_PORT, errno);
        return ESP_FAIL;
    }

    if (xTaskCreate(listen_task, "telnet_listen", TELNET_LISTEN_STACK,
                    (void *)(intptr_t)fd, TELNET_TASK_PRIORITY,
                    NULL) != pdPASS) {
        ESP_LOGE(TAG, "task creation failed");
        close(fd);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Telnet honeypot listening on port %d",
             TELNET_HONEYPOT_PORT);

    return ESP_OK;
}
