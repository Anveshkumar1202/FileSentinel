
"""FileSentinel - Professional Cybersecurity Dashboard v4.0"""

import streamlit as st
import pandas as pd

from integrity_scan import scan_integrity, get_scan_summary
from reports import generate_event_report

from database import (
    create_table,
    create_event_table,
    create_protection_tables,
    get_baseline,
    get_events,
    get_file_count,
    is_admin_configured,
    setup_admin_password,
    verify_admin_password,
    get_backup_history,
    restore_baseline_backup,
    get_baseline_audit
)

from alerts import get_alerts, get_alert_summary
from baseline import create_baseline
from monitor import create_observer


# ==========================================
# PAGE CONFIG
# ==========================================

st.set_page_config(
    page_title="FileSentinel | Security Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)



# ==========================================
# CUSTOM CSS - FIXED LAYOUT
# ==========================================

st.markdown("""
<style>
.stApp {
    background: #080f1c;
    color: #e5edf7;
}

[data-testid="stMainBlockContainer"],
.main .block-container {
    max-width: 100% !important;
    width: 100% !important;
    padding: 2rem 2.5rem 3rem 2.5rem !important;
}

section[data-testid="stSidebar"] {
    min-width: 270px !important;
    width: 270px !important;
    background: #0c1727;
    border-right: 1px solid #263b54;
}

h1, h2, h3 {
    color: #f1f6ff !important;
}

p, label {
    color: #bdcde0;
}

div[data-testid="stMetric"] {
    background: linear-gradient(145deg, #172b43, #101c2d);
    border: 1px solid #294764;
    border-radius: 14px;
    padding: 20px;
    min-height: 110px;
}

div[data-testid="stMetricLabel"] {
    color: #a9bfd5 !important;
}

div[data-testid="stMetricValue"] {
    color: #67e8f9 !important;
    font-size: 30px;
    font-weight: 750;
}

.stButton > button {
    background: linear-gradient(110deg, #087eaa, #155eaa);
    color: white;
    border: 1px solid #238bb7;
    border-radius: 9px;
    min-height: 42px;
    font-weight: 650;
}

.stButton > button:hover {
    border-color: #67e8f9;
    color: white;
}

.stDownloadButton > button {
    background: #142b42;
    color: #67e8f9;
    border: 1px solid #28516c;
    border-radius: 9px;
}

div[data-testid="stDataFrame"] {
    border: 1px solid #294764;
    border-radius: 12px;
}

button[data-baseweb="tab"] {
    color: #a9bfd5;
    font-weight: 650;
}

button[data-baseweb="tab"][aria-selected="true"] {
    color: #67e8f9;
}

hr {
    border-color: #263b54 !important;
}

</style>
""", unsafe_allow_html=True)


# ==========================================
# DATABASE INITIALIZATION
# ==========================================

create_table()
create_event_table()
create_protection_tables()


# ==========================================
# SESSION STATE
# ==========================================

if "observer" not in st.session_state:
    st.session_state.observer = None

if "monitoring" not in st.session_state:
    st.session_state.monitoring = False

if "scan_results" not in st.session_state:
    st.session_state.scan_results = None


# ==========================================
# HELPER FUNCTIONS
# ==========================================

def section_heading(eyebrow, heading, description=None):
    st.markdown(
        f"""
        <div class="section-label">{eyebrow}</div>
        """,
        unsafe_allow_html=True
    )

    st.subheader(heading)

    if description:
        st.caption(description)



# ==========================================
# HERO HEADER - NATIVE STREAMLIT
# ==========================================

with st.container(border=True):

    hero_col1, hero_col2 = st.columns([3, 1])

    with hero_col1:
        st.caption("CYBERSECURITY MONITORING CENTER")
        st.title("🛡️ FileSentinel")
        st.write(
            "Real-Time File Integrity Monitoring "
            "& Threat Detection System"
        )

    with hero_col2:
        st.markdown("### SYSTEM STATUS")

        if st.session_state.monitoring:
            st.success("● ACTIVE")
        else:
            st.warning("● STOPPED")

st.divider()



# ==========================================
# SIDEBAR
# ==========================================

st.sidebar.markdown("## 🛡️ FileSentinel")
st.sidebar.caption("SECURITY CONTROL CENTER")

st.sidebar.divider()

# ------------------------------------------
# MONITORING CONTROLS
# ------------------------------------------

st.sidebar.markdown("### Monitoring Controls")

if not st.session_state.monitoring:

    if st.sidebar.button(
        "▶ Start Monitoring",
        use_container_width=True
    ):

        try:
            observer = create_observer()
            observer.start()

            st.session_state.observer = observer
            st.session_state.monitoring = True

            st.rerun()

        except Exception as error:
            st.sidebar.error(str(error))

else:

    st.sidebar.success("🟢 Monitoring Active")

    if st.sidebar.button(
        "⏹ Stop Monitoring",
        use_container_width=True
    ):

        observer = st.session_state.observer

        if observer:
            observer.stop()
            observer.join(timeout=3)

        st.session_state.observer = None
        st.session_state.monitoring = False

        st.rerun()


if st.sidebar.button(
    "🔄 Refresh Dashboard",
    use_container_width=True
):
    st.rerun()


# ------------------------------------------
# BASELINE PROTECTION
# ------------------------------------------

st.sidebar.divider()
st.sidebar.markdown("### 🔐 Baseline Protection")

admin_configured = is_admin_configured()

admin_password = ""

if not admin_configured:

    st.sidebar.info("Create your admin password to get started.")

    new_password = st.sidebar.text_input(
        "New Password",
        type="password",
        key="new_admin_password"
    )

    confirm_password = st.sidebar.text_input(
        "Confirm Password",
        type="password",
        key="confirm_admin_password"
    )

    if st.sidebar.button(
        "Create Admin Password",
        use_container_width=True
    ):

        if not new_password or not confirm_password:
            st.sidebar.error("Enter both password fields.")

        elif new_password != confirm_password:
            st.sidebar.error("Passwords do not match.")

        else:
            success, message = setup_admin_password(new_password)

            if success:
                st.sidebar.success(message)
                st.rerun()
            else:
                st.sidebar.error(message)

else:

    st.sidebar.success("Admin protection enabled")

    admin_password = st.sidebar.text_input(
        "Admin Password",
        type="password",
        key="baseline_admin_password"
    )

    if st.sidebar.button(
        "🔒 Update Trusted Baseline",
        use_container_width=True
    ):

        if not admin_password:
            st.sidebar.error("Enter your admin password.")

        else:
            result = create_baseline(admin_password)

            if result["success"]:

                st.session_state.scan_results = None

                st.sidebar.success(
                    f'Baseline updated: {result["count"]} files'
                )

                st.rerun()

            else:
                st.sidebar.error(result["message"])


# ------------------------------------------
# BACKUP RESTORE
# ------------------------------------------

if admin_configured:

    st.sidebar.divider()
    st.sidebar.markdown("### ♻️ Backup & Restore")

    backups = get_backup_history()

    if backups:

        backup_options = {
            f"Backup #{item[0]} | {item[2]} files": item[0]
            for item in backups
        }

        selected_backup = st.sidebar.selectbox(
            "Available Backups",
            options=list(backup_options.keys())
        )

        if st.sidebar.button(
            "Restore Backup",
            use_container_width=True
        ):

            if not admin_password:
                st.sidebar.error("Enter admin password first.")

            elif not verify_admin_password(admin_password):
                st.sidebar.error("Incorrect admin password.")

            else:
                backup_id = backup_options[selected_backup]

                success, message = restore_baseline_backup(
                    backup_id,
                    admin_password=admin_password
                )

                if success:
                    st.session_state.scan_results = None
                    st.sidebar.success(message)
                    st.rerun()
                else:
                    st.sidebar.error(message)

    else:
        st.sidebar.caption("No backup snapshots available yet.")


st.sidebar.divider()

st.sidebar.caption(
    "FileSentinel v4.0 | Security Monitoring"
)


# ==========================================
# DASHBOARD TABS
# ==========================================

overview_tab, scanner_tab, baseline_tab, reports_tab = st.tabs([
    "📊 Overview",
    "🔍 Integrity Scanner",
    "🗂️ Baseline",
    "📄 Reports & Audit"
])


# ==========================================
# TAB 1 - OVERVIEW
# ==========================================

with overview_tab:

    refresh_interval = (
        3 if st.session_state.monitoring else None
    )

    @st.fragment(run_every=refresh_interval)
    def live_dashboard():

        alerts = get_alerts()
        summary = get_alert_summary()
        file_count = get_file_count()
        events = get_events()

        total_events = len(events)

        section_heading(
            "SYSTEM OVERVIEW",
            "Security Operations Center",
            "Monitor file activity and security events in real time."
        )

        # METRIC CARDS

        col1, col2, col3, col4 = st.columns(4)

        col1.metric(
            "📁 Monitored Files",
            file_count
        )

        col2.metric(
            "⚡ Total Events",
            total_events
        )

        col3.metric(
            "🔴 High Alerts",
            summary["HIGH"]
        )

        col4.metric(
            "🟠 Medium Alerts",
            summary["MEDIUM"]
        )

        st.divider()

        # STATUS

        section_heading(
            "SYSTEM HEALTH",
            "Monitoring Status"
        )

        status_col, info_col = st.columns([1, 2])

        with status_col:

            if st.session_state.monitoring:

                st.success("🟢 SYSTEM ACTIVE")

                st.caption(
                    "File system monitoring is currently running."
                )

            else:

                st.warning("🔴 SYSTEM STOPPED")

                st.caption(
                    "Start monitoring from the left control panel."
                )

        with info_col:

            st.markdown("""
            <div class="info-card">
                <div class="info-card-title">
                    SHA-256 Integrity Engine
                </div>
                <div class="info-card-text">
                    File hashes are compared with trusted baseline
                    records to identify unexpected content changes.
                </div>
            </div>
            """, unsafe_allow_html=True)

        st.divider()

        # ALERTS

        section_heading(
            "THREAT INTELLIGENCE",
            "Recent Security Alerts"
        )

        if alerts:

            alert_df = pd.DataFrame(alerts)

            st.dataframe(
                alert_df,
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info("No security alerts have been recorded.")

        st.divider()

        # RECENT ACTIVITY

        section_heading(
            "ACTIVITY MONITOR",
            "Recent File Events"
        )

        if events:

            events_df = pd.DataFrame(
                events[:10],
                columns=[
                    "File Path",
                    "Event Type",
                    "Details",
                    "Event Time"
                ]
            )

            st.dataframe(
                events_df,
                use_container_width=True,
                hide_index=True
            )

        else:
            st.info("No file activity available yet.")

    live_dashboard()


# ==========================================
# TAB 2 - INTEGRITY SCANNER
# ==========================================

with scanner_tab:

    section_heading(
        "FILE ANALYSIS",
        "Advanced Integrity Scanner",
        "Compare current file hashes against your trusted baseline."
    )

    st.markdown("""
    <div class="info-card">
        <div class="info-card-title">
            🔬 SHA-256 Integrity Analysis
        </div>
        <div class="info-card-text">
            The scanner checks monitored files and classifies them
            as SAFE, MODIFIED, NEW FILE, MISSING or UNREADABLE.
        </div>
    </div>
    """, unsafe_allow_html=True)

    if st.button(
        "🔎 Run Full Integrity Scan",
        type="primary",
        use_container_width=True
    ):

        with st.spinner("Analyzing file integrity..."):

            try:
                st.session_state.scan_results = scan_integrity()

            except Exception as error:

                st.session_state.scan_results = None

                st.error(f"Scan failed: {error}")


    scan_results = st.session_state.scan_results

    if scan_results is not None:

        if scan_results:

            scan_summary = get_scan_summary(scan_results)

            st.divider()

            section_heading(
                "SCAN RESULTS",
                "Integrity Analysis Summary"
            )

            col1, col2, col3 = st.columns(3)

            col1.metric(
                "Total Files",
                scan_summary["TOTAL"]
            )

            col2.metric(
                "🟢 Safe Files",
                scan_summary["SAFE"]
            )

            col3.metric(
                "🔴 Modified Files",
                scan_summary["MODIFIED"]
            )

            col4, col5, col6 = st.columns(3)

            col4.metric(
                "🆕 New Files",
                scan_summary["NEW FILE"]
            )

            col5.metric(
                "❌ Missing Files",
                scan_summary["MISSING"]
            )

            col6.metric(
                "⚠️ Unreadable Files",
                scan_summary["UNREADABLE"]
            )

            st.divider()

            section_heading(
                "DETAILED ANALYSIS",
                "File-by-File Scan Results"
            )

            scan_df = pd.DataFrame(scan_results)

            st.dataframe(
                scan_df,
                use_container_width=True,
                hide_index=True
            )

            if (
                scan_summary["MODIFIED"] == 0
                and scan_summary["MISSING"] == 0
                and scan_summary["UNREADABLE"] == 0
            ):

                st.success(
                    "All baseline files passed the integrity checks. "
                    "No modified, missing or unreadable files detected."
                )

            else:

                st.warning(
                    "Integrity issues detected. Review the scan results."
                )

            scan_csv = scan_df.to_csv(
                index=False
            ).encode("utf-8")

            st.download_button(
                "⬇️ Download Integrity Report",
                data=scan_csv,
                file_name="FileSentinel_Integrity_Report.csv",
                mime="text/csv",
                use_container_width=True
            )

        else:

            st.info("No files or baseline records found.")

    else:

        st.info(
            "Click 'Run Full Integrity Scan' to begin file analysis."
        )


# ==========================================
# TAB 3 - BASELINE
# ==========================================

with baseline_tab:

    section_heading(
        "TRUSTED FILE DATABASE",
        "File Integrity Baseline",
        "Your trusted reference hashes are stored in the SQLite database."
    )

    baseline = get_baseline()

    col1, col2 = st.columns(2)

    col1.metric(
        "Trusted Files",
        len(baseline)
    )

    col2.metric(
        "Available Backups",
        len(get_backup_history())
    )

    st.divider()

    if baseline:

        baseline_df = pd.DataFrame(
            baseline,
            columns=[
                "File Path",
                "SHA-256 Hash",
                "Last Updated"
            ]
        )

        st.dataframe(
            baseline_df,
            use_container_width=True,
            hide_index=True
        )

        baseline_csv = baseline_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "⬇️ Export Baseline CSV",
            data=baseline_csv,
            file_name="FileSentinel_Baseline.csv",
            mime="text/csv"
        )

    else:

        st.info(
            "No trusted baseline found. Create one from the sidebar."
        )

    st.divider()

    section_heading(
        "RECOVERY",
        "Baseline Backup History"
    )

    backups = get_backup_history()

    if backups:

        backup_df = pd.DataFrame(
            backups,
            columns=[
                "Backup ID",
                "Backup Created",
                "Files Stored"
            ]
        )

        st.dataframe(
            backup_df,
            use_container_width=True,
            hide_index=True
        )

    else:

        st.info("No baseline backups available yet.")


# ==========================================
# TAB 4 - REPORTS & AUDIT
# ==========================================

with reports_tab:

    section_heading(
        "SECURITY DOCUMENTATION",
        "Reports & Audit Center",
        "Export security events and review baseline management history."
    )

    st.markdown("""
    <div class="info-card">
        <div class="info-card-title">
            📄 Security Event Report
        </div>
        <div class="info-card-text">
            Export recorded file activity and security events
            for review and documentation.
        </div>
    </div>
    """, unsafe_allow_html=True)

    csv_report = generate_event_report()

    st.download_button(
        "⬇️ Download Security Event Report",
        data=csv_report,
        file_name="FileSentinel_Security_Report.csv",
        mime="text/csv",
        use_container_width=True
    )

    st.divider()

    section_heading(
        "ADMINISTRATIVE HISTORY",
        "Baseline Audit Log",
        "Track when the trusted baseline was updated or restored."
    )

    audit_records = get_baseline_audit()

    if audit_records:

        audit_df = pd.DataFrame(
            audit_records,
            columns=[
                "Action",
                "Details",
                "Event Time"
            ]
        )

        st.dataframe(
            audit_df,
            use_container_width=True,
            hide_index=True
        )

        audit_csv = audit_df.to_csv(
            index=False
        ).encode("utf-8")

        st.download_button(
            "⬇️ Download Audit Log",
            data=audit_csv,
            file_name="FileSentinel_Audit_Log.csv",
            mime="text/csv"
        )

    else:

        st.info("No administrative audit records available.")




# ==========================================
# FOOTER
# ==========================================

st.divider()

with st.container(border=True):

    st.markdown("### 🛡️ FileSentinel")

    st.caption(
        "Real-Time File Integrity Monitoring System"
    )

    st.markdown(
        "Python  •  Streamlit  •  SQLite  •  Watchdog  •  SHA-256"
    )

    st.caption(
        "Security Dashboard Version 4.0"
    )

    st.caption(
        "Built for cybersecurity monitoring and file integrity analysis."
    )
