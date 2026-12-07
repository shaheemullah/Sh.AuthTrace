# Sh.AuthTrace

### Terminal-Based Authentication and Security Monitoring System

Sh.AuthTrace is a Python-based cybersecurity project designed to simulate a secure terminal authentication system and monitor login activities. It provides password protection, authentication event logging, and basic security analysis to identify repeated failed login attempts.

## Features

* **User Registration:** Create accounts with unique usernames and passwords.
* **Secure Password Storage:** Uses PBKDF2-HMAC-SHA256 hashing with randomly generated salts.
* **User Authentication:** Verify passwords during login.
* **Failed Login Tracking:** Records unsuccessful login attempts.
* **Login Cancellation:** Allows users to cancel the login process and return to the main menu.
* **Authentication Logging:** Maintains records of successful and failed login attempts.
* **Security Log Analysis:** Analyzes authentication logs and identifies usernames with repeated failed attempts.
* **Security Reports:** Generates CSV reports containing authentication analysis results.

## Technologies Used

* Python 3
* JSON
* CSV
* Hashlib
* Getpass
* HMAC
* Datetime

All libraries used are part of Python's standard library. No external packages are required.

## Project Structure

```text
ShAuthTrace/
│
├── app.py
├── README.md
├── requirements.txt
├── .gitignore
│
├── logs/
│   └── auth_events.csv
│
└── reports/
    └── security_summary.csv
```

**Note:** The `logs/` and `reports/` folders and their CSV files are generated automatically when the application runs. They do not need to be uploaded to GitHub.

## How to Run

### 1\. Clone the Repository

```bash
git clone https://github.com/shaheemullah/ShAuthTrace.git
```

### 2\. Navigate to the Project Folder

```bash
cd ShAuthTrace
```

### 3\. Run the Application

```bash
python app.py
```

## Application Menu

The application provides four main options:

1. **Create Account** – Register a new user.
2. **Login** – Authenticate using registered credentials.
3. **Analyze Security Logs** – Examine login activity and generate a security report.
4. **Exit** – Close the application.

## Security Analysis

Sh.AuthTrace records authentication events in a CSV log file.

The security analysis feature examines failed login attempts and flags usernames that reach the configured threshold of repeated failures.

The generated security summary is saved in:

```text
reports/security\_summary.csv
```

## Project Limitations

* This project is a local terminal-based authentication simulator.
* It does not authenticate users against Windows or Linux operating-system accounts.
* It does not identify the actual IP address of login attempts.
* Security alerts are based on recorded local authentication events.
* It is an educational prototype and is not intended for production authentication systems.

## Future Enhancements

* Account lockout after repeated failed attempts.
* Real-time security alerts.
* IP-based login monitoring.
* Graphical user interface.
* Advanced security analytics and visualization.

## Author

**Shaheemullah**

A cybersecurity learning project focused on authentication security and login activity monitoring.


## Screenshots

### 1. Account Creation and Login
![Account Creation and Login](screenshots/createlogin_account.png)

### 2. User Data Storage (`users.json`)
![User Data Storage](screenshots/userdata.png)

### 3. Security Analysis
![Security Analysis](screenshots/security_analysis.png)

### 4. Generated Security Reports (`security_summary.csv`)
![Generated Reports](screenshots/reports.png)

### 5. Authentication Logs (`auth_events.csv`)
![Authentication Logs](screenshots/logs.png)
