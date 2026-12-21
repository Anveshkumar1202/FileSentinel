
from database import get_events


def classify_alert(event_type):
    """
    Assign a severity level to a security event.
    """

    event_type = event_type.upper()

    if event_type in ("MODIFIED", "DELETED"):
        return "HIGH"

    elif event_type in ("NEW FILE", "MOVED"):
        return "MEDIUM"

    elif event_type == "CREATED":
        return "LOW"

    else:
        return "INFO"


def get_alerts():
    """
    Retrieve security events and classify them.
    """

    events = get_events()

    alerts = []

    for file_path, event_type, details, event_time in events:

        severity = classify_alert(event_type)

        alert = {
            "file": file_path,
            "event": event_type,
            "severity": severity,
            "details": details,
            "time": event_time
        }

        alerts.append(alert)

    return alerts


def display_alerts():
    """
    Display security alerts in the terminal.
    """

    alerts = get_alerts()

    print("\n================================")
    print(" FILE SENTINEL SECURITY ALERTS")
    print("================================")

    if not alerts:
        print("No security events recorded.")
        return

    for alert in alerts:

        print("\n------------------------------")
        print(f"Severity : {alert['severity']}")
        print(f"Event    : {alert['event']}")
        print(f"File     : {alert['file']}")
        print(f"Details  : {alert['details']}")
        print(f"Time     : {alert['time']}")


def get_alert_summary():
    """
    Count alerts according to severity.
    """

    alerts = get_alerts()

    summary = {
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0
    }

    for alert in alerts:
        summary[alert["severity"]] += 1

    return summary


if __name__ == "__main__":

    display_alerts()

    summary = get_alert_summary()

    print("\n================================")
    print(" ALERT SUMMARY")
    print("================================")

    for severity, count in summary.items():
        print(f"{severity}: {count}")
