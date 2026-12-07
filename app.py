
import csv
import json
import hashlib
import hmac
import secrets
import getpass
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

# Project directories
BASE_DIR = Path(__file__).resolve().parent
USERS_FILE = BASE_DIR / "users.json"
LOG_FILE = BASE_DIR / "logs" / "auth_events.csv"
REPORT_FILE = BASE_DIR / "reports" / "security_summary.csv"

THRESHOLD = 5
ITERATIONS = 300000


# -------------------------------
# PASSWORD SECURITY
# -------------------------------

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        ITERATIONS
    )

    return {
        "salt": salt.hex(),
        "hash": hashed.hex()
    }


def verify_password(password, record):
    salt = bytes.fromhex(record["salt"])

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        ITERATIONS
    )

    return hmac.compare_digest(
        hashed.hex(),
        record["hash"]
    )


# -------------------------------
# USER DATABASE
# -------------------------------

def load_users():
    if not USERS_FILE.exists():
        return {}

    try:
        with open(USERS_FILE, "r") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        print("Could not read user database.")
        return {}


def save_users(users):
    with open(USERS_FILE, "w") as file:
        json.dump(users, file, indent=4)


# -------------------------------
# AUTHENTICATION LOGGING
# -------------------------------

def record_login(username, status):

    LOG_FILE.parent.mkdir(exist_ok=True)

    new_file = not LOG_FILE.exists()

    with open(LOG_FILE, "a", newline="") as file:

        writer = csv.writer(file)

        if new_file:
            writer.writerow([
                "Timestamp",
                "Username",
                "Status",
                "Source"
            ])

        writer.writerow([
            datetime.now(timezone.utc).isoformat(),
            username,
            status,
            "LOCAL_TERMINAL"
        ])


# -------------------------------
# REGISTER ACCOUNT
# -------------------------------

def register():

    users = load_users()

    print("\n===== CREATE ACCOUNT =====")

    username = input("Enter username: ").strip()

    if not username or len(username) > 40 or any(c.isspace() for c in username):
        print("Invalid username.")
        return

    if username in users:
        print("Username already exists!")
        return

    password = getpass.getpass("Enter password: ")

    if len(password) < 8:
        print("Password must contain at least 8 characters.")
        return

    confirm = getpass.getpass("Confirm password: ")

    if password != confirm:
        print("Passwords do not match!")
        return

    users[username] = hash_password(password)

    save_users(users)

    print("\nAccount created successfully!")


# -------------------------------
# LOGIN SYSTEM
# -------------------------------



def login():
    users = load_users()

    username = input("Enter username: ").strip()

    if username not in users:
        print("Account does not exist!")
        return

    while True:
        password = getpass.getpass(
            "Enter password (or type CANCEL to go back): "
        )

        # Check whether the user wants to cancel
        if password.upper() == "CANCEL":
            print("\nLogin cancelled! Returning to main menu...")
            return

        if verify_password(password, users[username]):
            print("\nLogin successful! Welcome,", username)
            record_login(username, "SUCCESS")
            break
        else:
            print("\nIncorrect password! Please try again.")
            record_login(username, "FAILED")




# -------------------------------
# SECURITY LOG ANALYZER
# -------------------------------

def analyze_logs():

    print("\n===== SECURITY LOG ANALYZER =====")

    if not LOG_FILE.exists():
        print("No login records found.")
        return

    failed_attempts = Counter()

    with open(LOG_FILE, "r", newline="") as file:

        reader = csv.DictReader(file)

        for row in reader:

            if row["Status"] == "FAILED":

                failed_attempts[row["Username"]] += 1

    REPORT_FILE.parent.mkdir(exist_ok=True)

    with open(REPORT_FILE, "w", newline="") as file:

        writer = csv.writer(file)

        writer.writerow([
            "Username",
            "Failed Attempts",
            "Security Status"
        ])

        for username, count in failed_attempts.items():

            if count >= THRESHOLD:
                status = "FLAG FOR REVIEW"
            else:
                status = "Below Threshold"

            writer.writerow([
                username,
                count,
                status
            ])

    print("\nFailed Login Summary:")

    if not failed_attempts:
        print("No failed login attempts found.")

    for username, count in failed_attempts.items():

        print(f"{username}: {count} failed attempts")

        if count >= THRESHOLD:
            print("WARNING: Suspicious activity detected!")

    print("\nSecurity analysis completed.")
    print("Report saved at:", REPORT_FILE)


# -------------------------------
# MAIN MENU
# -------------------------------

def main():

    while True:

        print("\n========================================")
        print(" TERMINAL AUTHENTICATION SECURITY MONITOR")
        print("========================================")

        print("1. Create Account")
        print("2. Login")
        print("3. Analyze Security Logs")
        print("4. Exit")

        choice = input("\nSelect an option: ").strip()

        if choice == "1":
            register()

        elif choice == "2":
            login()

        elif choice == "3":
            analyze_logs()

        elif choice == "4":
            print("\nExiting application...")
            break

        else:
            print("\nInvalid choice!")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        print("\nApplication closed.")
