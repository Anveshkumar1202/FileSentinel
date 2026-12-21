# 🛡️ FileSentinel
### Real-Time File Integrity Monitoring System

FileSentinel is a Python-based cybersecurity project that monitors files and detects unauthorized or unexpected changes using SHA-256 hashing.

It provides real-time file event monitoring, integrity scanning, baseline management, security alerts, and report generation through a Streamlit dashboard.

## 🚀 Features

- **SHA-256 Hashing:** Generates unique SHA-256 hashes to verify file integrity.
- **Baseline Management:** Stores trusted file hashes for future comparison.
- **Real-Time Monitoring:** Detects file creation, modification, deletion, and movement.
- **Integrity Scanner:** Identifies modified, new, missing, safe, and unreadable files.
- **Security Alerts:** Records suspicious file activity.
- **Dashboard:** Displays monitoring status, events, and integrity results.
- **Reports:** Exports security event reports in CSV format.
- **Baseline Protection:** Includes password-based baseline management and backup/restore functionality.

## 🧰 Technologies Used

- Python
- Streamlit
- SQLite
- Watchdog
- SHA-256 / hashlib
- Pandas

## 📂 Project Structure

```text
FileSentinel/
│
├── alerts.py
├── app.py
├── baseline.py
├── database.py
├── hash_engine.py
├── integrity_scan.py
├── monitor.py
├── reports.py
├── requirements.txt
├── .gitignore
├── README.md
│
└── data/
    └── .gitkeep
```

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

### 2. Open the project directory

```bash
cd FileSentinel
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

Windows:

```bash
venv\Scripts\activate
```

### 5. Install dependencies

```bash
pip install -r requirements.txt
```

### 6. Run FileSentinel

```bash
streamlit run app.py
```

The dashboard will open in your browser.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Monitored Files] --> B[File Monitoring]

    B --> C[Watchdog Event Detection]
    B --> D[Integrity Scanner]

    C --> E[SHA-256 Hash Engine]
    D --> E

    F[Baseline Manager] --> E
    E --> G[(SQLite Database)]

    C --> H[Security Alerts]
    H --> G

    G --> I[Streamlit Dashboard]
    I --> J[Reports and CSV Export]
```

## 🔍 How It Works

1. FileSentinel scans files inside the monitored directory.
2. SHA-256 hashes are generated for monitored files.
3. Trusted hashes are stored in the SQLite database as a baseline.
4. The monitoring engine detects file-system events.
5. The integrity scanner compares current hashes with trusted baseline hashes.
6. Suspicious changes are displayed through the dashboard and security event logs.

## 🎯 Project Objective

The main objective of FileSentinel is to demonstrate how file integrity monitoring can help identify unexpected changes to important files.

It is designed as an educational cybersecurity project demonstrating hashing, file-system monitoring, database management, and security reporting.

## ⚠️ Limitations

- FileSentinel detects and reports changes; it does not automatically block malicious activity.
- SHA-256 verifies file content integrity but does not identify whether a file is malicious.
- Local database and application-level password protection are not a substitute for a hardened security system.

## 🔮 Future Improvements

- Email notifications for suspicious events.
- Multi-user authentication and role-based access.
- Remote monitoring support.
- Improved audit-log protection.
- Deployment on a cloud server.

## 👨‍💻 Author

**Anvesh Kumar**

B.Tech Computer Science and Engineering

Cybersecurity Enthusiast

---

*Built as a Skill Internship Program (SIP) cybersecurity project.*