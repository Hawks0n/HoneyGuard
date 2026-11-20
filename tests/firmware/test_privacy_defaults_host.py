"""The build a user gets without changing any option: passwords are never
stored and message payloads are cut to a short sample."""
from tests.firmware.conftest import MQTT_PORT, TELNET_PORT, Conn, Honeypot
from tests.firmware.test_mqtt_host import classify, connect, publish


def test_default_build_redacts_passwords_and_samples_payloads(build):
    pot = Honeypot(build("default"))
    try:
        c = Conn(MQTT_PORT)
        c.send(connect(user="admin", password="s3cret-pass"))
        assert c.recv(4) == b"\x20\x02\x00\x00"
        ev = pot.next_event()
        assert "username=admin&password_len=11" in ev["payload"]
        assert "s3cret" not in ev["payload"]
        assert classify(ev) == ("credential_attempt", 60)

        c.send(publish("home/alarm/code", b"0123456789ABCDEFsecret-tail"))
        ev = pot.next_event()
        assert ev["payload"] == "qos=0&retain=0&len=27&data=0123456789ABCDEF..."
        c.close()

        t = Conn(TELNET_PORT)
        t.read_until(b"login: ")
        t.send("root\r\n")
        t.read_until(b"Password: ")
        t.send("hunter2\r\n")
        ev = pot.next_event()
        assert ev["payload"] == "attempt=1&result=rejected&username=root&password_len=7"
        assert classify(ev) == ("credential_attempt", 60)
        t.close()
        assert pot.sanitizer_findings() == []
    finally:
        pot.stop()
