#pragma once

#include "esp_err.h"

/*
 * Start the MQTT honeypot listener on TCP 1883 in its own task.
 * Returns ESP_OK once the socket is listening and the task is running.
 */
esp_err_t mqtt_honeypot_start(void);
