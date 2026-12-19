# CyberSentry AI — Modern Role-Based Portal

A Flask starter platform with separate user and administrator experiences.

## Included
- User registration and login
- Role-based admin login
- Private user dashboard and case ownership checks
- Case submission, status updates, investigation notes
- Admin/user case conversation thread
- CSRF protection, password hashing, server-side validation
- PostgreSQL-compatible configuration for deployment

## Run on Windows 10
1. Install Python 3.11 or 3.12 from https://www.python.org/downloads/ and enable **Add Python to PATH**.
2. Extract the ZIP.
3. Double-click `run_windows.bat`.
4. Open http://127.0.0.1:5000
5. Register a normal user account.

The local run script creates a local administrator account:
- Email: `admin@cybersentry.local`
- Password: `ChangeMe123!`

Change this password immediately if you use the local demo. This local account is only created if it does not already exist.

## Deploy free using Render
1. Create a GitHub account and a new private repository.
2. Upload the project files to that repository (do not upload `.env`, databases, or real evidence).
3. Create a free Render account and choose **New + → Blueprint**. Connect your repository and select `render.yaml`.
4. Create a free PostgreSQL database in Render. Copy its **Internal Database URL** into the web service's `DATABASE_URL` environment variable if the services are in the same region; otherwise use the External URL.
5. Set `ADMIN_EMAIL` and a strong unique `ADMIN_PASSWORD` in the Render web service environment. Do not use the local demo password.
6. Set a long random `SECRET_KEY` (Render can generate it).
7. Deploy. Render assigns a public `*.onrender.com` address if the name is available.

Free hosting/database limits and policies can change. Free web services may sleep when idle. Some free database offerings expire or have limited storage/retention. Check current Render terms before relying on it for important records.

## Important limitations
- This is a hackathon/demo foundation, not production-certified digital forensics software.
- Use synthetic or authorized case information only. Do not upload confidential evidence or personal data to free hosting.
- Evidence upload and live threat-intelligence reputation lookups are not implemented in this version.
- Configure backups, durable object storage, rate limiting, email verification, audit logging, and security review before real-world use.
- SQLite is for local testing. Use PostgreSQL for hosted deployment.
