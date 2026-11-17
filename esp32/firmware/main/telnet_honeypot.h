#pragma once

#include "esp_err.h"

/*
 * Start the Telnet decoy on TCP 23. It shows a login prompt, records the
 * attempts, and (optionally) a prompt that answers every command with
 * "not found". Nothing a client types is ever executed.
 */
esp_err_t telnet_honeypot_start(void);
