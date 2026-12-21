"""CSV report utilities."""

import pandas as pd
from alerts import get_alerts


def generate_event_report():
    """
    Generate a CSV report containing security events.
    """

    alerts = get_alerts()

    columns = [
        "file",
        "event",
        "severity",
        "details",
        "time"
    ]

    if not alerts:
        return pd.DataFrame(columns=columns).to_csv(index=False)

    report_df = pd.DataFrame(alerts, columns=columns)

    return report_df.to_csv(index=False)
