/*
 * HONEYGUARD MQTT honeypot (TCP 1883).
 *
 * A deliberately small MQTT 3.1 / 3.1.1 endpoint written on raw sockets. It
 * accepts any credentials, acknowledges PUBLISH / SUBSCRIBE correctly, never
 * delivers or stores messages, and reports what it sees to the backend.
 *
 * Scope and guarantees:
 *   - MQTT 3.1 (level 3) and 3.1.1 (level 4) sessions are accepted.
 *   - MQTT 5 CONNECT is parsed (so client id / username are captured) and
 *     then refused with a v5 CONNACK, reason 0x84 "Unsupported Protocol
 *     Version". No MQTT 5 session is ever established.
 *   - QoS 0, 1 and 2 PUBLISH are acknowledged as the spec requires
 *     (PUBACK, or PUBREC -> PUBREL -> PUBCOMP).
 *   - One client is served at a time. Every read, write and session has a
 *     finite deadline and packets are size-capped, so a hostile peer cannot
 *     hold the task. Reporting is queued and rate-limited by the reporter.
 *   - Received bytes are only ever copied, escaped and reported; nothing is
 *     executed or interpreted beyond MQTT framing.
 *   - Passwords are reported as a length only unless
 *     HONEYGUARD_CAPTURE_PASSWORDS is set; message payloads are sampled to
 *     HONEYGUARD_PAYLOAD_SAMPLE_BYTES.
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
#include "mqtt_honeypot.h"

#ifndef MQTT_HONEYPOT_PORT
#define MQTT_HONEYPOT_PORT 1883
#endif

#define MQTT_TASK_STACK          5120   /* 4096 left little room for logging */
#define MQTT_TASK_PRIORITY       5
#define MQTT_LISTEN_BACKLOG      2

#define MQTT_MAX_PACKET          1024   /* cap on Remaining Length */
#define MQTT_MAX_FILTERS         16     /* per SUBSCRIBE / UNSUBSCRIBE */
#ifndef MQTT_FIRST_BYTE_MS
#define MQTT_FIRST_BYTE_MS       5000   /* time allowed to start talking */
#endif
#ifndef MQTT_IDLE_MS
#define MQTT_IDLE_MS             15000  /* max wait for the next packet */
#endif
#ifndef MQTT_SESSION_MS
#define MQTT_SESSION_MS          60000  /* hard cap on one connection */
#endif
#define MQTT_SEND_MS             2000   /* total time to send one reply */

#define MQTT_EVENTS_PER_SESSION  8      /* plus one DISCONNECT summary */
#define MQTT_FIELD_BYTES         64     /* client id / user / topic */

static const char *TAG = "HG_MQTT";

typedef struct {
    int fd;
    char ip[INET_ADDRSTRLEN];
    uint32_t start_ms;
    uint32_t idle_ms;
    int events;
    unsigned packets;
    bool connected;
    const char *close_reason;
} mqtt_session_t;

/* Single task => static scratch buffers keep the task stack small. */
static uint8_t s_packet[MQTT_MAX_PACKET];
static char s_endpoint[224];
static char s_payload[640];

/* ------------------------------------------------------------- reporting */

static void emit(mqtt_session_t *s, const char *endpoint,
                 const char *method, const char *payload)
{
    if (s->events >= MQTT_EVENTS_PER_SESSION) {
        return;
    }

    s->events++;
    ESP_LOGW(TAG, "%s from %s: %s", method, s->ip, endpoint);
    honeyguard_report_event(s->ip, "MQTT", "mqtt", endpoint, method, payload);
}

static void emit_violation(mqtt_session_t *s, const char *reason,
                           unsigned packet_type)
{
    hg_sb_t sb;

    hg_sb_init(&sb, s_payload, sizeof(s_payload));
    hg_sb_puts(&sb, "reason=");
    hg_sb_puts(&sb, reason);
    hg_sb_puts(&sb, "&packet_type=");
    hg_sb_putu(&sb, packet_type);

    s->close_reason = "protocol_violation";
    emit(s, "mqtt/violation", "MALFORMED", s_payload);
}

/* ------------------------------------------------------------ socket I/O */

static hg_io_t mqtt_recv(mqtt_session_t *s, uint8_t *buf, size_t len,
                         uint32_t budget_ms)
{
    return hg_recv_exact(s->fd, buf, len, budget_ms, s->start_ms,
                         MQTT_SESSION_MS);
}

static bool mqtt_send(mqtt_session_t *s, const uint8_t *buf, size_t len)
{
    return hg_send_all(s->fd, buf, len, MQTT_SEND_MS);
}

/* ------------------------------------------------------ packet primitives */

typedef struct {
    const uint8_t *p;
    size_t left;
} cur_t;

static bool rd_u8(cur_t *c, uint8_t *out)
{
    if (c->left < 1) {
        return false;
    }
    *out = c->p[0];
    c->p += 1;
    c->left -= 1;
    return true;
}

static bool rd_u16(cur_t *c, uint16_t *out)
{
    if (c->left < 2) {
        return false;
    }
    *out = (uint16_t)(((uint16_t)c->p[0] << 8) | c->p[1]);
    c->p += 2;
    c->left -= 2;
    return true;
}

/* Length-prefixed field (UTF-8 string or binary data). */
static bool rd_bin(cur_t *c, const uint8_t **data, uint16_t *len)
{
    if (!rd_u16(c, len) || c->left < *len) {
        return false;
    }
    *data = c->p;
    c->p += *len;
    c->left -= *len;
    return true;
}

/* MQTT 5 property block: variable-byte length followed by that many bytes. */
static bool skip_properties(cur_t *c)
{
    uint32_t value = 0;
    uint32_t shift = 0;
    uint8_t byte;

    for (int i = 0; i < 4; i++) {
        if (!rd_u8(c, &byte)) {
            return false;
        }
        value |= (uint32_t)(byte & 0x7f) << shift;
        shift += 7;

        if ((byte & 0x80) == 0) {
            if (c->left < value) {
                return false;
            }
            c->p += value;
            c->left -= value;
            return true;
        }
    }

    return false;
}

/* Well-formed UTF-8 as MQTT requires: no NUL, overlongs or surrogates. */
static bool utf8_valid(const uint8_t *s, size_t n)
{
    size_t i = 0;

    while (i < n) {
        uint8_t c = s[i];
        size_t need;
        uint32_t cp;
        uint32_t min;

        if (c == 0) {
            return false;
        }

        if (c < 0x80) {
            i++;
            continue;
        }

        if ((c & 0xe0) == 0xc0) {
            need = 1; cp = c & 0x1f; min = 0x80;
        } else if ((c & 0xf0) == 0xe0) {
            need = 2; cp = c & 0x0f; min = 0x800;
        } else if ((c & 0xf8) == 0xf0) {
            need = 3; cp = c & 0x07; min = 0x10000;
        } else {
            return false;
        }

        if (n - i - 1 < need) {
            return false;
        }

        for (size_t k = 1; k <= need; k++) {
            if ((s[i + k] & 0xc0) != 0x80) {
                return false;
            }
            cp = (cp << 6) | (s[i + k] & 0x3f);
        }

        if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
            return false;
        }

        i += need + 1;
    }

    return true;
}

/* PUBLISH topic name: non-empty, valid UTF-8, no wildcards. */
static bool topic_name_valid(const uint8_t *s, size_t n)
{
    if (n == 0 || !utf8_valid(s, n)) {
        return false;
    }

    for (size_t i = 0; i < n; i++) {
        if (s[i] == '#' || s[i] == '+') {
            return false;
        }
    }

    return true;
}

/*
 * Topic filter: '+' must fill a whole level; '#' must fill the last level.
 */
static bool topic_filter_valid(const uint8_t *s, size_t n)
{
    if (n == 0 || !utf8_valid(s, n)) {
        return false;
    }

    size_t level_start = 0;

    for (size_t i = 0; i <= n; i++) {
        if (i < n && s[i] != '/') {
            continue;
        }

        size_t level_len = i - level_start;

        for (size_t k = level_start; k < i; k++) {
            if (s[k] == '+' && level_len != 1) {
                return false;
            }
            if (s[k] == '#' && (level_len != 1 || i != n)) {
                return false;
            }
        }

        level_start = i + 1;
    }

    return true;
}

static bool bytes_equal(const uint8_t *data, uint16_t len, const char *text)
{
    return len == strlen(text) && memcmp(data, text, len) == 0;
}

/* -------------------------------------------------------- packet handlers */

typedef enum {
    STEP_CONTINUE,
    STEP_CLOSE
} step_t;

static step_t handle_connect(mqtt_session_t *s, uint8_t flags, cur_t c)
{
    const uint8_t *name = NULL, *client_id = NULL;
    const uint8_t *will_topic = NULL, *will_msg = NULL;
    const uint8_t *user = NULL, *pass = NULL;
    uint16_t name_len = 0, client_id_len = 0;
    uint16_t will_topic_len = 0, will_msg_len = 0;
    uint16_t user_len = 0, pass_len = 0;
    uint16_t keepalive = 0;
    uint8_t level = 0, cflags = 0;

    if (flags != 0 ||
        !rd_bin(&c, &name, &name_len) ||
        !rd_u8(&c, &level) ||
        !rd_u8(&c, &cflags) ||
        !rd_u16(&c, &keepalive)) {
        emit_violation(s, "connect_header", 1);
        return STEP_CLOSE;
    }

    bool is_mqtt = bytes_equal(name, name_len, "MQTT");
    bool is_mqisdp = bytes_equal(name, name_len, "MQIsdp");

    if (!is_mqtt && !is_mqisdp) {
        emit_violation(s, "connect_protocol_name", 1);
        return STEP_CLOSE;
    }

    if ((is_mqisdp && level != 3) || (is_mqtt && level != 4 && level != 5)) {
        /* Known protocol name, unsupported level: 3.x CONNACK, code 1. */
        static const uint8_t refuse[] = {0x20, 0x02, 0x00, 0x01};

        mqtt_send(s, refuse, sizeof(refuse));
        emit_violation(s, "connect_protocol_level", 1);
        return STEP_CLOSE;
    }

    bool clean = (cflags & 0x02) != 0;
    bool will = (cflags & 0x04) != 0;
    uint8_t will_qos = (cflags >> 3) & 0x03;
    bool will_retain = (cflags & 0x20) != 0;
    bool has_pass = (cflags & 0x40) != 0;
    bool has_user = (cflags & 0x80) != 0;

    if ((cflags & 0x01) != 0 ||                     /* reserved bit */
        will_qos == 3 ||
        (!will && (will_qos != 0 || will_retain)) ||
        (level != 5 && has_pass && !has_user)) {
        emit_violation(s, "connect_flags", 1);
        return STEP_CLOSE;
    }

    bool ok = true;

    if (level == 5) {
        ok = skip_properties(&c);
    }

    ok = ok && rd_bin(&c, &client_id, &client_id_len) &&
         utf8_valid(client_id, client_id_len);

    if (ok && will) {
        if (level == 5) {
            ok = skip_properties(&c);
        }
        ok = ok && rd_bin(&c, &will_topic, &will_topic_len) &&
             topic_name_valid(will_topic, will_topic_len) &&
             rd_bin(&c, &will_msg, &will_msg_len);
    }

    if (ok && has_user) {
        ok = rd_bin(&c, &user, &user_len) && utf8_valid(user, user_len);
    }

    if (ok && has_pass) {
        ok = rd_bin(&c, &pass, &pass_len);
    }

    if (!ok || c.left != 0) {
        emit_violation(s, "connect_payload", 1);
        return STEP_CLOSE;
    }

    /* Reply first so the client is not kept waiting on the backend call. */
    step_t next = STEP_CONTINUE;
    const char *result = "accepted";

    if (level == 5) {
        /* v5 CONNACK: no session, reason 0x84, zero properties. */
        static const uint8_t refuse_v5[] = {0x20, 0x03, 0x00, 0x84, 0x00};

        mqtt_send(s, refuse_v5, sizeof(refuse_v5));
        result = "refused_mqtt5_unsupported";
        next = STEP_CLOSE;
    } else if (client_id_len == 0 && (level == 3 || !clean)) {
        static const uint8_t refuse_id[] = {0x20, 0x02, 0x00, 0x02};

        mqtt_send(s, refuse_id, sizeof(refuse_id));
        result = "refused_client_id";
        next = STEP_CLOSE;
    } else {
        static const uint8_t accept_ack[] = {0x20, 0x02, 0x00, 0x00};

        if (!mqtt_send(s, accept_ack, sizeof(accept_ack))) {
            next = STEP_CLOSE;
        }

        s->connected = true;

        if (keepalive > 0) {
            uint32_t ms = (uint32_t)keepalive * 1500U;

            s->idle_ms = ms < MQTT_IDLE_MS ? ms : MQTT_IDLE_MS;
        }
    }

    /*
     * Field separator is '&' on purpose: the backend analyzer treats ';'
     * as a command-injection indicator. "username=" / "password=" appear
     * only when the client actually supplied credentials.
     */
    hg_sb_t sb;

    hg_sb_init(&sb, s_payload, sizeof(s_payload));
    hg_sb_puts(&sb, "result=");
    hg_sb_puts(&sb, result);
    hg_sb_puts(&sb, "&level=");
    hg_sb_putu(&sb, level);
    hg_sb_puts(&sb, "&clean=");
    hg_sb_putu(&sb, clean ? 1U : 0U);
    hg_sb_puts(&sb, "&keepalive=");
    hg_sb_putu(&sb, keepalive);
    hg_sb_puts(&sb, "&client_id=");
    hg_sb_put_escaped(&sb, client_id, client_id_len, MQTT_FIELD_BYTES);

    if (will) {
        hg_sb_puts(&sb, "&will_topic=");
        hg_sb_put_escaped(&sb, will_topic, will_topic_len, MQTT_FIELD_BYTES);
        hg_sb_puts(&sb, "&will_msg=");
        hg_sb_put_escaped(&sb, will_msg, will_msg_len, MQTT_FIELD_BYTES);
    }

    if (has_user) {
        hg_sb_puts(&sb, "&username=");
        hg_sb_put_escaped(&sb, user, user_len, MQTT_FIELD_BYTES);
    }

    if (has_pass) {
#if HONEYGUARD_CAPTURE_PASSWORDS
        hg_sb_puts(&sb, "&password=");
        hg_sb_put_escaped(&sb, pass, pass_len, MQTT_FIELD_BYTES);
#else
        (void)pass;
        hg_sb_puts(&sb, "&password_len=");
        hg_sb_putu(&sb, pass_len);
#endif
    }

    emit(s, "mqtt/connect", "CONNECT", s_payload);

    return next;
}

static step_t handle_publish(mqtt_session_t *s, uint8_t flags, cur_t c)
{
    bool dup = (flags & 0x08) != 0;
    uint8_t qos = (flags >> 1) & 0x03;
    bool retain = (flags & 0x01) != 0;
    const uint8_t *topic = NULL;
    uint16_t topic_len = 0;
    uint16_t packet_id = 0;

    if (qos == 3 || (qos == 0 && dup)) {
        emit_violation(s, "publish_flags", 3);
        return STEP_CLOSE;
    }

    if (!rd_bin(&c, &topic, &topic_len) ||
        !topic_name_valid(topic, topic_len)) {
        emit_violation(s, "publish_topic", 3);
        return STEP_CLOSE;
    }

    if (qos > 0 && (!rd_u16(&c, &packet_id) || packet_id == 0)) {
        emit_violation(s, "publish_packet_id", 3);
        return STEP_CLOSE;
    }

    if (qos > 0) {
        uint8_t ack[4] = {
            (uint8_t)(qos == 1 ? 0x40 : 0x50), 0x02,
            (uint8_t)(packet_id >> 8), (uint8_t)(packet_id & 0xff)
        };

        if (!mqtt_send(s, ack, sizeof(ack))) {
            return STEP_CLOSE;
        }
    }

    hg_sb_t sb;

    hg_sb_init(&sb, s_endpoint, sizeof(s_endpoint));
    hg_sb_put_escaped(&sb, topic, topic_len, MQTT_FIELD_BYTES);

    hg_sb_init(&sb, s_payload, sizeof(s_payload));
    hg_sb_puts(&sb, "qos=");
    hg_sb_putu(&sb, qos);
    hg_sb_puts(&sb, "&retain=");
    hg_sb_putu(&sb, retain ? 1U : 0U);
    hg_sb_puts(&sb, "&len=");
    hg_sb_putu(&sb, (unsigned)c.left);
    hg_sb_puts(&sb, "&data=");
    hg_sb_put_escaped(&sb, c.p, c.left, HONEYGUARD_PAYLOAD_SAMPLE_BYTES);

    emit(s, s_endpoint, "PUBLISH", s_payload);

    return STEP_CONTINUE;
}

/* SUBSCRIBE (with_options) and UNSUBSCRIBE share framing. */
static step_t handle_subscription(mqtt_session_t *s, uint8_t flags, cur_t c,
                                  bool with_options)
{
    unsigned type = with_options ? 8U : 10U;
    uint8_t reply[4 + MQTT_MAX_FILTERS];
    uint16_t packet_id = 0;
    unsigned count = 0;
    hg_sb_t endpoint, list;

    if (flags != 0x02 || !rd_u16(&c, &packet_id) || packet_id == 0 ||
        c.left == 0) {
        emit_violation(s, "subscription_header", type);
        return STEP_CLOSE;
    }

    hg_sb_init(&endpoint, s_endpoint, sizeof(s_endpoint));
    hg_sb_init(&list, s_payload, sizeof(s_payload));
    hg_sb_puts(&list, "filters=");

    while (c.left > 0) {
        const uint8_t *filter = NULL;
        uint16_t filter_len = 0;
        uint8_t options = 0;

        if (count >= MQTT_MAX_FILTERS ||
            !rd_bin(&c, &filter, &filter_len) ||
            !topic_filter_valid(filter, filter_len)) {
            emit_violation(s, "subscription_filter", type);
            return STEP_CLOSE;
        }

        if (with_options) {
            /*
             * Only 3.x sessions reach this point, so the options byte is
             * just the requested QoS: upper six bits must be zero.
             */
            if (!rd_u8(&c, &options) || options > 2) {
                emit_violation(s, "subscribe_options", type);
                return STEP_CLOSE;
            }
            reply[4 + count] = options;     /* grant what was asked */
        }

        if (count == 0) {
            hg_sb_put_escaped(&endpoint, filter, filter_len, MQTT_FIELD_BYTES);
        } else {
            hg_sb_putc(&list, ',');
        }
        hg_sb_put_escaped(&list, filter, filter_len, MQTT_FIELD_BYTES);

        count++;
    }

    size_t reply_len;

    if (with_options) {
        reply[0] = 0x90;
        reply[1] = (uint8_t)(2 + count);
        reply_len = 4 + count;
    } else {
        reply[0] = 0xb0;
        reply[1] = 0x02;
        reply_len = 4;
    }
    reply[2] = (uint8_t)(packet_id >> 8);
    reply[3] = (uint8_t)(packet_id & 0xff);

    if (!mqtt_send(s, reply, reply_len)) {
        return STEP_CLOSE;
    }

    if (with_options) {
        emit(s, s_endpoint, "SUBSCRIBE", s_payload);
    }

    return STEP_CONTINUE;
}

static step_t handle_packet(mqtt_session_t *s, uint8_t header, cur_t c)
{
    uint8_t type = header >> 4;
    uint8_t flags = header & 0x0f;

    if (!s->connected) {
        if (type != 1) {
            emit_violation(s, "first_packet_not_connect", type);
            return STEP_CLOSE;
        }
        return handle_connect(s, flags, c);
    }

    switch (type) {
    case 3:
        return handle_publish(s, flags, c);

    case 6: {   /* PUBREL -> PUBCOMP */
        uint16_t packet_id = 0;

        if (flags != 0x02 || !rd_u16(&c, &packet_id) || packet_id == 0 ||
            c.left != 0) {
            emit_violation(s, "pubrel", type);
            return STEP_CLOSE;
        }

        uint8_t comp[4] = {
            0x70, 0x02, (uint8_t)(packet_id >> 8), (uint8_t)(packet_id & 0xff)
        };

        return mqtt_send(s, comp, sizeof(comp)) ? STEP_CONTINUE : STEP_CLOSE;
    }

    case 8:
        return handle_subscription(s, flags, c, true);

    case 10:
        return handle_subscription(s, flags, c, false);

    case 12: {  /* PINGREQ -> PINGRESP */
        static const uint8_t pong[] = {0xd0, 0x00};

        if (flags != 0 || c.left != 0) {
            emit_violation(s, "pingreq", type);
            return STEP_CLOSE;
        }

        return mqtt_send(s, pong, sizeof(pong)) ? STEP_CONTINUE : STEP_CLOSE;
    }

    case 14:    /* DISCONNECT */
        if (flags != 0 || c.left != 0) {
            emit_violation(s, "disconnect", type);
        } else {
            s->close_reason = "client_disconnect";
        }
        return STEP_CLOSE;

    case 1:
        emit_violation(s, "second_connect", type);
        return STEP_CLOSE;

    default:
        /* Server-to-client or reserved packet types. */
        emit_violation(s, "unexpected_packet_type", type);
        return STEP_CLOSE;
    }
}

/* --------------------------------------------------------------- session */

static void note_io_end(mqtt_session_t *s, hg_io_t io)
{
    if (io == HG_IO_CLOSED) {
        s->close_reason = "peer_closed";
    } else if ((uint32_t)(hg_now_ms() - s->start_ms) >= MQTT_SESSION_MS) {
        s->close_reason = "session_limit";
    } else {
        s->close_reason = "idle_timeout";
    }
}

static void serve_client(mqtt_session_t *s)
{
    /*
     * Look at the first bytes without consuming them. Port scanners and
     * non-MQTT clients are reported with a sample of what they sent.
     */
    uint8_t probe[48];

    hg_set_timeout(s->fd, SO_RCVTIMEO, MQTT_FIRST_BYTE_MS);

    int n = (int)recv(s->fd, probe, sizeof(probe), MSG_PEEK);

    if (n <= 0) {
        emit(s, "mqtt/connection", "TCP", "reason=no_data");
        return;
    }

    if ((probe[0] >> 4) != 1) {
        hg_sb_t sb;

        hg_sb_init(&sb, s_payload, sizeof(s_payload));
        hg_sb_puts(&sb, "reason=not_mqtt&data=");
        hg_sb_put_escaped(&sb, probe, (size_t)n, sizeof(probe));
        emit(s, "mqtt/violation", "MALFORMED", s_payload);
        return;
    }

    for (;;) {
        uint8_t header;
        uint32_t remaining = 0;
        uint32_t shift = 0;
        bool length_ok = false;
        hg_io_t io = mqtt_recv(s, &header, 1, s->idle_ms);

        if (io != HG_IO_OK) {
            note_io_end(s, io);
            return;
        }

        for (int i = 0; i < 4; i++) {
            uint8_t byte;

            io = mqtt_recv(s, &byte, 1, MQTT_FIRST_BYTE_MS);
            if (io != HG_IO_OK) {
                note_io_end(s, io);
                return;
            }

            remaining |= (uint32_t)(byte & 0x7f) << shift;
            shift += 7;

            if ((byte & 0x80) == 0) {
                length_ok = true;
                break;
            }
        }

        if (!length_ok) {
            emit_violation(s, "remaining_length", header >> 4);
            return;
        }

        if (remaining > MQTT_MAX_PACKET) {
            hg_sb_t sb;

            hg_sb_init(&sb, s_payload, sizeof(s_payload));
            hg_sb_puts(&sb, "reason=oversized_packet&packet_type=");
            hg_sb_putu(&sb, header >> 4);
            hg_sb_puts(&sb, "&declared_len=");
            hg_sb_putu(&sb, (unsigned)remaining);
            s->close_reason = "protocol_violation";
            emit(s, "mqtt/violation", "MALFORMED", s_payload);
            return;
        }

        if (remaining > 0 &&
            mqtt_recv(s, s_packet, remaining, MQTT_FIRST_BYTE_MS) != HG_IO_OK) {
            emit_violation(s, "truncated_packet", header >> 4);
            return;
        }

        s->packets++;

        cur_t c = { s_packet, remaining };

        if (handle_packet(s, header, c) == STEP_CLOSE) {
            return;
        }
    }
}

/* One summary per accepted session: why it ended and how much it did. */
static void report_disconnect(mqtt_session_t *s)
{
    hg_sb_t sb;

    hg_sb_init(&sb, s_payload, sizeof(s_payload));
    hg_sb_puts(&sb, "reason=");
    hg_sb_puts(&sb, s->close_reason != NULL ? s->close_reason : "closed");
    hg_sb_puts(&sb, "&packets=");
    hg_sb_putu(&sb, s->packets);
    hg_sb_puts(&sb, "&duration_ms=");
    hg_sb_putu(&sb, (unsigned)(hg_now_ms() - s->start_ms));

    ESP_LOGI(TAG, "DISCONNECT %s: %s", s->ip, s_payload);
    honeyguard_report_event(s->ip, "MQTT", "mqtt", "mqtt/disconnect",
                            "DISCONNECT", s_payload);
}

static void mqtt_task(void *arg)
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

        mqtt_session_t session = {
            .fd = fd,
            .start_ms = hg_now_ms(),
            .idle_ms = MQTT_IDLE_MS,
        };

        hg_peer_ip(&peer, session.ip, sizeof(session.ip));
        ESP_LOGI(TAG, "Connection from %s", session.ip);

        serve_client(&session);

        if (session.connected) {
            report_disconnect(&session);
        }

        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
}

esp_err_t mqtt_honeypot_start(void)
{
    int fd = hg_listen_tcp(MQTT_HONEYPOT_PORT, MQTT_LISTEN_BACKLOG);

    if (fd < 0) {
        ESP_LOGE(TAG, "listen on %d failed: errno %d",
                 MQTT_HONEYPOT_PORT, errno);
        return ESP_FAIL;
    }

    if (xTaskCreate(mqtt_task, "mqtt_honeypot", MQTT_TASK_STACK,
                    (void *)(intptr_t)fd, MQTT_TASK_PRIORITY,
                    NULL) != pdPASS) {
        ESP_LOGE(TAG, "task creation failed");
        close(fd);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "MQTT honeypot listening on port %d", MQTT_HONEYPOT_PORT);

    return ESP_OK;
}
