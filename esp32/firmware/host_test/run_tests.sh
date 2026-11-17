#!/bin/sh
# Builds the MQTT honeypot for the PC (no ESP32 needed) and runs the protocol
# tests against it. Requires gcc and python3. Run from any directory.
set -e
cd "$(dirname "$0")"
OUT="${TMPDIR:-/tmp}"
FLAGS="-std=gnu11 -O1 -Wall -Wextra -Werror -Wformat-truncation=2 -Wshadow -Wconversion -Wno-sign-conversion -fsanitize=address,undefined -DMQTT_HONEYPOT_PORT=18830 -DMQTT_FIRST_BYTE_MS=1000 -DMQTT_IDLE_MS=2000 -Istubs -I../main"
gcc $FLAGS -DMQTT_RATE_MAX_EVENTS=100000 host_main.c ../main/mqtt_honeypot.c -o "$OUT/hg_mqtt_host" -lpthread
gcc $FLAGS -DMQTT_RATE_MAX_EVENTS=3 host_main.c ../main/mqtt_honeypot.c -o "$OUT/hg_mqtt_host_limited" -lpthread
python3 test_mqtt.py "$OUT/hg_mqtt_host" "$OUT/hg_mqtt_host_limited" "$(cd ../../.. && pwd)"
