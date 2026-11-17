# MQTT honeypot: what changed and how to verify it

## Files
- `main/mqtt_honeypot.c`, `main/mqtt_honeypot.h` (new): the TCP 1883 service.
- `main/honeyguard_report.h` (new): shared reporter declaration.
- `main/honeyguard_main.c`: reporter now takes protocol/service; HTTP events
  are sent with the same fields as before; `app_main` starts MQTT after HTTP.
- `main/CMakeLists.txt`: adds `mqtt_honeypot.c`.
- `sdkconfig`: `CONFIG_LWIP_MAX_SOCKETS` 10 -> 16 (the HTTP server alone can
  claim all 10, leaving none for MQTT or for reporting to the backend).
- `host_test/`: PC build + 48 protocol tests. Not part of the firmware build.

## Behaviour
- MQTT 3.1 and 3.1.1 sessions accepted with any credentials.
- MQTT 5 CONNECT is parsed for client id / credentials, then refused with a
  v5 CONNACK (reason 0x84). No MQTT 5 session is established.
- QoS 0/1/2 PUBLISH acknowledged per spec; SUBSCRIBE, UNSUBSCRIBE, PINGREQ,
  DISCONNECT handled. Nothing is stored or delivered to subscribers.
- Malformed packets close the connection and are reported.
- Limits: one client at a time, 1024-byte packets, 15 s idle, 60 s per
  connection, 6 events per connection, 20 events per minute overall.

## Events sent to /attacks (protocol "MQTT", service "mqtt")
| method | endpoint | payload |
|---|---|---|
| CONNECT | mqtt/connect | result, level, clean, keepalive, client_id, will, username, password |
| PUBLISH | topic | qos, retain, len, data sample |
| SUBSCRIBE | first filter | filters=... |
| MALFORMED | mqtt/violation | reason, packet_type or data sample |
| TCP | mqtt/connection | reason=no_data (connect without sending anything) |

Non-printable bytes are written as \xNN.

## PC tests (no board needed)
    sh esp32/firmware/host_test/run_tests.sh

## On the board
    cd esp32\firmware
    idf.py build
    idf.py -p COMx flash monitor

Expect in the serial log: `HG_MQTT: MQTT honeypot listening on port 1883`.

From Kali (replace ESP_IP):
    nc -zv ESP_IP 1883
    mosquitto_pub -h ESP_IP -t home/door/cmd -m unlock -q 1 -u admin -P admin
    mosquitto_sub -h ESP_IP -t '#' -v        # dropped after 60 s by design

Then on the backend:
    GET /attacks?protocol=MQTT      -> CONNECT / PUBLISH / SUBSCRIBE records
    GET /blockchain/verify          -> valid: true, block count increased
