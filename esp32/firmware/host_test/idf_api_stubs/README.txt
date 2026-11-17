Hand-written declarations of the ESP-IDF calls used by honeyguard_main.c and
backend_client.c. They exist only so those two files can be syntax- and
type-checked on a PC (tests/firmware/test_firmware_sources.py).

They are NOT the real ESP-IDF headers and prove nothing about API
compatibility with a particular ESP-IDF release. Only `idf.py build` does.
