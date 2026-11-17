/* Decides which HTTP requests the device reports. Portable C. */
#pragma once

#include <stdbool.h>
#include <stddef.h>

/*
 * True if the path or payload matches a reporting rule. Both the raw text
 * and its percent-decoded form are checked. scratch is working memory of
 * scratch_size bytes (at least 64).
 */
bool hg_http_is_suspicious(const char *path, const char *payload,
                           char *scratch, size_t scratch_size);

/*
 * Overwrite ordinary-looking password values with '*' in place (length is
 * preserved). A value containing quotes, spaces or shell/SQL punctuation is
 * left alone: it is an attack string, not a credential, and the backend
 * needs it to classify the request.
 */
void hg_http_redact_passwords(char *payload);
