def analyze_attack(
    protocol: str,
    service: str,
    endpoint: str | None = None,
    method: str | None = None,
    payload: str | None = None
) -> tuple[str, int]:
    payload_lower = (payload or "").lower()
    endpoint_lower = (endpoint or "").lower()
    protocol_upper = protocol.upper()

    # Highest-risk patterns first
    if any(
        keyword in payload_lower
        for keyword in [
            ";",
            "&&",
            "||",
            "wget ",
            "curl ",
            "/bin/sh",
            "/bin/bash",
            "chmod ",
            "rm -rf",
        ]
    ):
        return "command_injection_attempt", 90

    if "../" in payload_lower or "../" in endpoint_lower:
        return "path_traversal_attempt", 75

    if any(
        keyword in payload_lower
        for keyword in [
            "password=",
            "username=",
            "admin:admin",
            "root:root",
        ]
    ):
        return "credential_attempt", 60

    if (
        protocol_upper == "HTTP"
        and endpoint_lower in ["/login", "/admin", "/admin/login"]
    ):
        return "suspicious_login_activity", 40

    return "unknown", 10