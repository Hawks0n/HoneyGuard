#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "http_detect.h"

static bool contains_ci(const char *text, const char *needle)
{
    size_t needle_len = strlen(needle);

    if (needle_len == 0) {
        return false;
    }

    for (; *text != '\0'; text++) {
        size_t i = 0;

        while (i < needle_len && text[i] != '\0' &&
               tolower((unsigned char)text[i]) ==
               tolower((unsigned char)needle[i])) {
            i++;
        }

        if (i == needle_len) {
            return true;
        }
    }

    return false;
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    c = (char)tolower((unsigned char)c);
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

/* Percent-decode ('+' becomes a space). Output is always NUL-terminated;
 * decoded NUL bytes are dropped so the result stays a C string. */
static void percent_decode(const char *in, char *out, size_t out_size)
{
    size_t n = 0;

    while (*in != '\0' && n + 1 < out_size) {
        if (in[0] == '%' && hex_value(in[1]) >= 0 && hex_value(in[2]) >= 0) {
            char c = (char)((hex_value(in[1]) << 4) | hex_value(in[2]));

            if (c != '\0') {
                out[n++] = c;
            }
            in += 3;
        } else {
            out[n++] = (*in == '+') ? ' ' : *in;
            in++;
        }
    }

    out[n] = '\0';
}

/* Exact path, or the start of a deeper path ("/admin", "/admin/x"). */
static const char *const sensitive_paths[] = {
    "/login", "/admin", "/wp-login.php", "/phpmyadmin", "/manager/html",
    "/.env", "/HNAP1", "/cgi-bin", "/boaform", "/setup.cgi", "/config",
};

static bool is_sensitive_path(const char *path)
{
    for (size_t i = 0;
         i < sizeof(sensitive_paths) / sizeof(sensitive_paths[0]); i++) {
        size_t len = strlen(sensitive_paths[i]);

        if (strncasecmp(path, sensitive_paths[i], len) == 0 &&
            (path[len] == '\0' || path[len] == '/' || path[len] == '?')) {
            return true;
        }
    }

    return false;
}

static const char *const needles[] = {
    /* path traversal and command injection (original rules) */
    "../", "..\\", ";", "&&", "||", "wget ", "curl ", "/bin/sh", "/bin/bash",
    "chmod ", "rm -rf", "busybox", "$(", "`", "/etc/passwd",
    /* credentials */
    "password=", "username=", "passwd=", "admin:admin", "root:root",
    /* SQL injection */
    "' or ", "'or ", "\" or ", "or 1=1", "union select", "union all select",
    "'--", "sleep(", "information_schema", "drop table",
    /* script injection */
    "<script", "javascript:", "onerror=",
};

static bool has_needle(const char *text)
{
    for (size_t i = 0; i < sizeof(needles) / sizeof(needles[0]); i++) {
        if (contains_ci(text, needles[i])) {
            return true;
        }
    }

    return false;
}

bool hg_http_is_suspicious(const char *path, const char *payload,
                           char *scratch, size_t scratch_size)
{
    if (path == NULL) {
        path = "";
    }
    if (payload == NULL) {
        payload = "";
    }

    if (is_sensitive_path(path) || has_needle(path) || has_needle(payload)) {
        return true;
    }

    if (scratch == NULL || scratch_size < 64) {
        return false;
    }

    /* Decode twice so %2527-style double encoding is seen as well. */
    percent_decode(path, scratch, scratch_size);
    if (is_sensitive_path(scratch) || has_needle(scratch)) {
        return true;
    }

    percent_decode(payload, scratch, scratch_size);
    if (has_needle(scratch)) {
        return true;
    }

    percent_decode(scratch, scratch, scratch_size);
    return has_needle(scratch);
}

static bool is_plain_secret_char(char c)
{
    return isalnum((unsigned char)c) || (c != '\0' && strchr("!@#$^*_-.~:,", c) != NULL);
}

void hg_http_redact_passwords(char *payload)
{
    static const char *const keys[] = {
        "password=", "passwd=", "pass=", "pwd=",
    };

    if (payload == NULL) {
        return;
    }

    for (char *p = payload; *p != '\0'; p++) {
        /* A key must start the text or follow a separator. */
        if (p != payload && strchr("&?; \n", p[-1]) == NULL &&
            !(p - payload >= 6 && strncmp(p - 6, "query=", 6) == 0) &&
            !(p - payload >= 5 && strncmp(p - 5, "body=", 5) == 0)) {
            continue;
        }

        for (size_t k = 0; k < sizeof(keys) / sizeof(keys[0]); k++) {
            size_t key_len = strlen(keys[k]);

            if (strncasecmp(p, keys[k], key_len) != 0) {
                continue;
            }

            char *value = p + key_len;
            char *end = value;
            bool plain = true;

            while (*end != '\0' && *end != '&') {
                char c = *end;

                /* Judge a percent-encoded byte by what it decodes to. */
                if (c == '%' && hex_value(end[1]) >= 0 &&
                    hex_value(end[2]) >= 0) {
                    c = (char)((hex_value(end[1]) << 4) | hex_value(end[2]));
                    end += 2;
                }

                if (!is_plain_secret_char(c)) {
                    plain = false;
                }
                end++;
            }

            if (plain) {
                memset(value, '*', (size_t)(end - value));
            }

            p = end - 1;
            break;
        }

        if (*p == '\0') {
            break;
        }
    }
}

bool hg_http_peer_to_text(const struct sockaddr *peer, char *out,
                          size_t out_size)
{
    static const unsigned char v4_mapped_prefix[12] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
    };
    const char *text = NULL;
    socklen_t cap;

    if (out == NULL || out_size == 0) {
        return false;
    }

    /* 64 bytes is more than any address text (IPv6 needs 46). */
    cap = (socklen_t)(out_size < 64 ? out_size : 64);

    if (peer != NULL && peer->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)peer;

        text = inet_ntop(AF_INET, &v4->sin_addr, out, cap);
    } else if (peer != NULL && peer->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)peer;
        const unsigned char *bytes = v6->sin6_addr.s6_addr;

        if (memcmp(bytes, v4_mapped_prefix, sizeof(v4_mapped_prefix)) == 0) {
            text = inet_ntop(AF_INET, bytes + 12, out, cap);
        } else {
            text = inet_ntop(AF_INET6, &v6->sin6_addr, out, cap);
        }
    }

    if (text == NULL) {
        strncpy(out, "0.0.0.0", out_size - 1);
        out[out_size - 1] = '\0';
        return false;
    }

    return true;
}
