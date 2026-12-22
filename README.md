# 🛡️ FileSentinel
### Real-Time File Integrity Monitoring System

**FileSentinel** is a Python-based cybersecurity tool designed to monitor files and detect unauthorized or unexpected changes using SHA-256 hashing.

It combines real-time file-system monitoring, integrity scanning, trusted baseline management, security event logging, and report generation in an interactive Streamlit dashboard.

Built as a Skill Internship Program (SIP) cybersecurity project and developed further as a portfolio project.

## 📸 Dashboard Preview

### Overview Dashboard
![FileSentinel Dashboard](screenshots/dashboard.png.png)

### Integrity Scanner
![Integrity Scanner](screenshots/integrity-scanner.png.png)

### Baseline Management
![Baseline Management](screenshots/baseline.png.png)

### Reports & Audit
![Reports and Audit](screenshots/reports.png.png)

## 🚀 Features

- **SHA-256 Hashing:** Calculates cryptographic hashes to verify file content integrity.
- **Trusted Baseline Management:** Stores reference hashes of trusted files for future integrity checks.
- **Real-Time File Monitoring:** Detects file creation, modification, deletion, and movement using Watchdog.
- **Integrity Scanner:** Identifies SAFE, MODIFIED, NEW FILE, MISSING, and UNREADABLE file statuses.
- **Security Event Logging:** Records detected file-system activity and integrity-related events.
- **Interactive Dashboard:** Displays monitoring status, security events, and integrity scan results.
- **Baseline Protection:** Supports password-protected baseline updates and restoration.
- **Backup & Restore:** Maintains baseline backups and provides restoration functionality.
- **Audit History:** Records baseline management actions.
- **CSV Reports:** Exports security monitoring and event data for further analysis.

## 🧰 Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core application logic |
| Streamlit | Interactive dashboard |
| SQLite | Local database and event storage |
| Watchdog | Real-time file-system monitoring |
| hashlib / SHA-256 | File integrity verification |
| Pandas | Data processing and report generation |

## 📄 License

This project is licensed under the MIT License.
See the [LICENSE](LICENSE) file for details.

## 📂 Project Structure

```text
FileSentinel/
│
├── app.py
├── alerts.py
├── baseline.py
├── database.py
├── hash_engine.py
├── integrity_scan.py
├── monitor.py
├── reports.py
│
├── requirements.txt
├── .gitignore
├── README.md
│
├── screenshots/
│   ├── dashboard.png.png
│   ├── integrity-scanner.png.png
│   ├── baseline.png.png
│   └── reports.png.png
│
└── data/
    ├── .gitkeep
    ├── monitored_files/
    │   └── .gitkeep
    └── reports/
        └── .gitkeep
```

Local databases, generated reports, virtual environments, and other runtime data are excluded from Git where appropriate.

## ⚙️ Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Anveshkumar1202/FileSentinel.git
```

### 2. Navigate to the project directory

```bash
cd FileSentinel
```

### 3. Create a virtual environment

```bash
python -m venv venv
```

### 4. Activate the virtual environment

**Windows PowerShell:**

```powershell
.\venv\Scripts\Activate.ps1
```

**Windows CMD:**

```cmd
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

The Streamlit dashboard will open in your browser.

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Monitored Files] --> B[File System Monitoring]
    A --> D[Integrity Scanner]

    B --> C[Watchdog Event Detection]
    C --> E[SHA-256 Hash Engine]
    D --> E

    F[Baseline Manager] --> E
    E --> G[(SQLite Database)]

    C --> H[Security Event Logging]
    H --> G

    G --> I[Streamlit Dashboard]
    I --> J[Integrity Results]
    I --> K[Reports and CSV Export]
    I --> L[Baseline Backup and Restore]
```

## 🔍 How It Works

1. FileSentinel monitors a designated directory for file-system activity.
2. The SHA-256 engine calculates hashes to represent file contents.
3. Trusted file hashes are stored in a local SQLite database as a baseline.
4. Watchdog detects file creation, modification, deletion, and movement events.
5. The integrity scanner compares current file states and hashes against the trusted baseline.
6. Unexpected changes and integrity mismatches are displayed through the dashboard.
7. Security events and baseline management actions are stored for review and reporting.

## 🔐 Baseline Protection

FileSentinel includes password-based protection for baseline management.

- Password verification before baseline updates.
- Baseline backups before replacement.
- Backup restoration with authentication.
- Audit records for baseline management operations.

This provides an additional application-level safeguard against accidental or unauthorized baseline changes.

## 🎯 Project Objective

The objective of FileSentinel is to demonstrate how file integrity monitoring can help identify unexpected changes to important files.

The project explores practical cybersecurity concepts including cryptographic hashing, file-system event monitoring, trusted baselines, security event logging, database management, and integrity reporting.

## ⚠️ Security Scope and Limitations

- FileSentinel detects and reports file changes; it does not automatically block malware or prevent file modification.
- SHA-256 verifies file content integrity but does not determine whether a file is malicious.
- The application is intended for local educational and demonstration use, not as a replacement for enterprise security monitoring.
- Local database storage and application-level password protection are not equivalent to a hardened security boundary.
- A user or attacker with sufficient local system access may modify the application or its database.

## 🔮 Future Improvements

- Email or external notifications for suspicious activity.
- Multi-user authentication and role-based access control.
- Remote monitoring and centralized event collection.
- Stronger audit-log protection.
- Improved configuration and deployment options.

## 👨‍💻 Author

**Anvesh Kumar**

B.Tech Computer Science and Engineering

Cybersecurity Enthusiast

GitHub: [Anveshkumar1202](https://github.com/Anveshkumar1202)

---

*Developed as a Skill Internship Program (SIP) cybersecurity project.*
