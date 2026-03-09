def normalize_event(parsed_event: dict):
    if not parsed_event:
        return None

    severity = "INFO"

    if parsed_event["event_type"] == "failed_login":
        severity = "MEDIUM"

    if parsed_event["event_type"] == "successful_login":
        severity = "LOW"

    normalized = {
        "timestamp": parsed_event["timestamp"],
        "source": parsed_event["host"],
        "service": parsed_event["service"],
        "event_type": parsed_event["event_type"],
        "username": parsed_event["username"],
        "source_ip": parsed_event["source_ip"],
        "severity": severity
    }

    return normalized