# 🔐 TrustVault

**Share private documents without losing control of them.**

TrustVault is a small web app for sharing sensitive files with other people. I built it around one simple idea: the browser can't be trusted to enforce permissions, so the server has to check them every single time. Hiding a download button is not security, and this project doesn't pretend it is.

## Contents

- [What it does](#what-it-does)
- [Tech stack](#tech-stack)
- [Running it on Windows](#running-it-on-windows)
- [Trying out the security features](#trying-out-the-security-features)
- [Running the tests](#running-the-tests)
- [API endpoints](#api-endpoints)
- [Design notes](#design-notes)
- [Known limitations](#known-limitations)
- [Project layout](#project-layout)

## What it does

- **Accounts:** register, log in and log out. Passwords are hashed with scrypt, and sessions are validated on the server.
- **Private by default:** everything you upload belongs to you alone. The limit is 15 MB, and it accepts PDF, TXT, DOCX, PNG, JPG/JPEG and CSV files.
- **Two kinds of sharing:** the owner can share a file as **view only** or **view and download**.
- **Server-side checks:** every view and download request goes through a permission check.
- **Instant revoke:** the app looks up the current share record on each request, and it never creates permanent public links. When you revoke access, it stops working right away.
- **Owner-only controls:** only the owner can share, revoke or delete a document.
- **Two lists:** the dashboard shows documents you own and documents shared with you.
- **Audit trail:** register, login, logout, upload, share, view, download, revoke and delete are all recorded.
- **Tamper-evident log:** SQLite triggers block updates and deletes on the audit table, and each entry stores a SHA-256 hash of the one before it. If someone edits the log, verifying the chain will show it.

## Tech stack

- Python 3.11+ with FastAPI and Uvicorn
- SQLite for the database
- Plain HTML, CSS and JavaScript for the frontend (no build step)
- pytest and httpx for the tests

## Running it on Windows

You need Python 3.11 or newer. Unzip the project, open the `trustvault_project` folder in VS Code, and run this in the terminal (PowerShell):

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Then open **http://127.0.0.1:8000** in your browser. The API docs are at **http://127.0.0.1:8000/api/docs**.

**If PowerShell says scripts are disabled**, run this first and try again. It only applies to the current terminal window:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

**The site only works while the server is running.** If you close the terminal or VS Code, the server stops and the page won't load until you start it again. Your accounts and files are saved in `data/` and `storage/`, so they'll still be there next time.

**Starting it again later:** you don't need to reinstall anything. Open the project folder, then run:

```powershell
.\.venv\Scripts\Activate.ps1
uvicorn app.main:app --reload
```

## Trying out the security features

The easiest way is to use two accounts at once, one in a normal browser window and one in an incognito window.

1. Register two accounts, for example `owner_demo` and `recipient_demo`.
2. Log in as the owner and upload a PDF or text file.
3. Share it with the recipient as **View only**.
4. Log in as the recipient. Viewing works, but downloading is refused by the server with a 403 error. To prove it, copy the view URL, replace `view` with `download` at the end, and open it.
5. Back as the owner, open **Access** and revoke the recipient. Then try the old view URL again. It should fail. The API returns 404 here on purpose, so it doesn't confirm that a private document exists.
6. Log in with a third account and try a document ID you copied. That should be refused too.
7. Click **Verify chain** on the dashboard to confirm the audit log is intact.

## Running the tests

With the virtual environment activated, run this from the project folder:

```powershell
pytest
```

## API endpoints

| Method | Endpoint | What it does |
|---|---|---|
| POST | `/api/register` | Create an account |
| POST | `/api/login` | Start a session |
| POST | `/api/logout` | End the session |
| GET | `/api/me` | Show the current account |
| POST | `/api/documents` | Upload a private document |
| GET | `/api/documents` | List owned and shared documents |
| POST | `/api/documents/{id}/shares` | Share a document with a user (owner only) |
| GET | `/api/documents/{id}/shares` | List who has access (owner only) |
| DELETE | `/api/shares/{share_id}` | Revoke access (owner only) |
| GET | `/api/documents/{id}/view` | View a document, permission checked |
| GET | `/api/documents/{id}/download` | Download a document, permission checked |
| DELETE | `/api/documents/{id}` | Delete a document (owner only) |
| GET | `/api/audit` | Show the activity trail |
| GET | `/api/audit/verify` | Verify the audit hash chain |

## Design notes

- **The interface isn't the security boundary.** Every protected route authenticates the session and checks the current permission in the database before doing anything.
- **Files are stored under random names** in a folder that isn't served as static content. The original filename is only kept as metadata.
- **Session cookies** are HttpOnly and SameSite=Strict. If you run this behind HTTPS, set `TRUSTVAULT_HTTPS=1` so the Secure flag is added too.
- **Set your own secret key.** Before deploying anywhere, set a long, private `TRUSTVAULT_SECRET_KEY`. Locally the app generates a temporary one, which means everyone gets logged out whenever the server restarts.
- **The audit log is tamper-evident, not tamper-proof.** Someone who can rewrite the whole database file and recompute every hash could still fool it. A stronger setup would export signed checkpoints to a separate append-only store.

## Known limitations

View-only access stops people from downloading through TrustVault, but it can't stop someone from taking a screenshot, photographing their screen, or saving the page using their browser or operating system. Once a person can see something, they can copy it. This project does not claim DRM-level protection.

It's built for a local demo and security coursework. Before using it for anything real, you'd want to add:

- HTTPS hosting
- Rate limiting
- Malware scanning on uploads
- Backups and monitoring
- Proper secret management
- Stricter file content validation
- An external checkpoint for the audit log

## Project layout

```text
trustvault_project/
├── app/
│   ├── __init__.py
│   ├── main.py
│   └── static/
│       ├── index.html
│       ├── styles.css
│       └── app.js
├── tests/
│   └── test_security.py
├── storage/                 # private file bytes, never served as static files
├── data/                    # SQLite database, created on first run
├── requirements.txt
├── THREATS.md
├── PROMPTS.md
└── README.md
```