import re
from datetime import datetime


AUTH_LOG_PATTERN = re.compile(
    r'(?P<month>\w+)\s+'
    r'(?P<day>\d+)\s+'
    r'(?P<time>\d+:\d+:\d+)\s+'
    r'(?P<host>\S+)\s+'
    r'(?P<service>\S+)\[\d+\]:\s+'
    r'(?P<message>.*)'
)


FAILED_LOGIN_PATTERN = re.compile(
    r'Failed password for (?P<user>\S+) from (?P<ip>\S+)'
)


SUCCESS_LOGIN_PATTERN = re.compile(
    r'Accepted password for (?P<user>\S+) from (?P<ip>\S+)'
)


def parse_auth_log(raw_log: str):
    match = AUTH_LOG_PATTERN.match(raw_log)

    if not match:
        return None

    data = match.groupdict()

    # Construct full timestamp (year assumed current)
    current_year = datetime.now().year
    timestamp_str = f"{data['month']} {data['day']} {current_year} {data['time']}"
    timestamp = datetime.strptime(timestamp_str, "%b %d %Y %H:%M:%S")

    event = {
        "timestamp": timestamp.isoformat(),
        "host": data["host"],
        "service": data["service"],
        "message": data["message"],
        "event_type": "unknown",
        "username": None,
        "source_ip": None
    }

    # Detect failed login
    failed_match = FAILED_LOGIN_PATTERN.search(data["message"])
    if failed_match:
        event["event_type"] = "failed_login"
        event["username"] = failed_match.group("user")
        event["source_ip"] = failed_match.group("ip")

    # Detect successful login
    success_match = SUCCESS_LOGIN_PATTERN.search(data["message"])
    if success_match:
        event["event_type"] = "successful_login"
        event["username"] = success_match.group("user")
        event["source_ip"] = success_match.group("ip")

    return event