# WasteGuard AI

**Detect the Hazard. Get Government Approval. Protect the Workforce.**

WasteGuard AI is a multi-portal workflow application for registering suspected industrial waste, recording inspections, uploading instrument CSV exports, preparing demonstration-only screening assessments, obtaining government decisions, routing approved waste to authorised facilities, assigning qualified workers, collecting evidence and tracking verification.

This repository follows the supplied PRD v2.1, TRD v2.1, Build Pack, Phase Guide, wireframes, rules and six supplied SQL phase scripts. Original source documents and sample data are preserved in `docs/`.

> **Safety and legal limitation:** this is a development/demo implementation, not a certified hazardous-waste classification or disposal authority. Assessment results are marked demonstration-only and require qualified expert review. XRF total concentration in mg/kg is not directly comparable with legal leachable limits in mg/L. Missing values are unknown, never safe. No treatment instruction is an operating procedure unless reviewed and approved by a qualified expert. Do not use this software alone to make real-world disposal decisions.

## 1. Architecture

```text
React + Vite + Tailwind (five portals)
                 |
        HTTPS / JSON / CSV uploads
                 |
        FastAPI modular backend
       auth / roles / location scope
        workflow / assessment / files
                 |
       SQLAlchemy + PostgreSQL
                 |
       Private local file storage
                 |
 PostgreSQL-backed background worker
      CSV parsing / OCR processing
```

The browser never connects directly to PostgreSQL. The frontend calls FastAPI. FastAPI authenticates the account, checks the selected role and applies jurisdiction, assignment or facility scope before returning records. Uploaded files are kept in a private storage directory; PostgreSQL stores metadata, relationships and SHA-256 checksums.

## 2. Portals

- **Admin:** users, role assignment, location hierarchy, facilities and reporting.
- **Supervisor:** waste registration, inspections, XRF/Raman CSV upload, demonstration assessment, proposal submission, facility routing and task allocation.
- **Government Officer:** proposal decisions, evidence review and verification endpoints.
- **Worker:** assigned tasks, progress updates, evidence upload and safety complaints.
- **Facility Officer:** facility requests and accepted facility-stage tasks.

The backend is the security boundary. Frontend route hiding is only a usability feature.

## 3. Prerequisites

- Windows 10/11, macOS or Linux
- Node.js 22.12+ and npm
- Python 3.13 (3.12+ should also work)
- Docker Desktop with Docker Compose **or** a local PostgreSQL 16 server
- Tesseract OCR installed and available on `PATH` for image OCR jobs

## 4. Start PostgreSQL

From the project root (`WasteGuard`):

```powershell
docker compose up -d db
```

This starts PostgreSQL 16 on `localhost:5432` and persists data in the `wasteguard_pgdata` Docker volume. The default password in `docker-compose.yml` is for local development only. Change it before any shared or deployed use.

## 5. Run the complete stack with Docker Compose (alternative)

From the project root, copy `.env.example` to `.env` and replace both values with strong local secrets. Then run:

```powershell
Copy-Item .env.example .env
docker compose up --build -d
docker compose logs -f api
```

The Compose stack starts PostgreSQL, applies Alembic migrations through the API container, starts FastAPI, starts the CSV/OCR worker and serves the React build through Nginx. Open `http://localhost:5173`; the API is at `http://localhost:8000/api/v1/docs`. Create the first Admin account with:

```powershell
docker compose exec api python scripts/create_admin.py
```

For local Compose, the frontend is built with `VITE_API_URL=http://localhost:8000/api/v1`. The local Compose defaults are for development only. Set a unique `POSTGRES_PASSWORD` and long random `TOKEN_SIGNING_KEY` in `.env` before sharing or deploying.

## 6. Configure the backend (manual development mode)

Open PowerShell terminal 1:

```powershell
cd backend
py -3.13 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `backend/.env` and set a strong signing key. Example configuration for the local Compose database:

```env
DATABASE_URL=postgresql+psycopg://wasteguard:local_wg_change_me@127.0.0.1:5432/wasteguard
TOKEN_SIGNING_KEY=replace-with-a-long-random-secret-value
FRONTEND_ORIGIN=http://127.0.0.1:5173
COOKIE_SECURE=false
WASTEGUARD_STORAGE=./private_storage
```

Do not commit `.env`. Keep the signing key stable: it also protects encrypted MFA secrets. In production, use HTTPS and set `COOKIE_SECURE=true`.

### Apply database migrations

Run once after PostgreSQL is ready:

```powershell
python -m app.migrate
```

Alembic applies `docs/database/phase1.sql` through `phase6.sql` in order, then the additive `phase7_mfa.sql` migration and the reference-data seed revision. It records completed revisions in Alembic’s `alembic_version` table. The supplied phase SQL files are preserved unchanged.

### Create the first administrator

```powershell
python scripts/create_admin.py
```

Enter the administrator email, full name and a password of at least 12 characters. The script prints a private `otpauth://` provisioning URI once. Add it to an authenticator app and keep it confidential. The first Admin has MFA required.

To enrol an Admin or Government Officer created later, sign in as Admin, use the user's **MFA setup** action, and add the one-time provisioning URI to an authenticator app.

### Start the API

```powershell
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

Open:

- Health: http://127.0.0.1:8000/api/v1/health
- Swagger: http://127.0.0.1:8000/api/v1/docs

### Start the background worker

Open PowerShell terminal 2:

```powershell
cd backend
.venv\Scripts\Activate.ps1
python -m app.worker
```

The worker claims queued PostgreSQL jobs using `FOR UPDATE SKIP LOCKED`. It handles the supplied XRF/Raman demonstration CSV formats and image OCR jobs. OCR requires the Tesseract executable installed separately. PDF OCR conversion and EXIF GPS extraction are not implemented yet.

## 7. Start the frontend

Open PowerShell terminal 3:

```powershell
cd frontend
npm install
```

Create `frontend/.env.local`:

```env
VITE_API_URL=http://127.0.0.1:8000/api/v1
```

Then run:

```powershell
npm run dev
```

Open http://127.0.0.1:5173. The frontend sends API requests to FastAPI. FastAPI connects to PostgreSQL using `DATABASE_URL` from `backend/.env`.

## 8. How the three layers connect

1. The user signs in through the React login page.
2. React sends email, password, selected portal role and (for Admin/Government) the six-digit authenticator code to `POST /api/v1/auth/login`.
3. FastAPI verifies Argon2id password hash, account status, role membership and MFA. It returns a short-lived access token and sets rotating refresh / CSRF cookies.
4. React sends the access token with each API request. It does not store passwords or refresh tokens in browser storage.
5. FastAPI checks role and database-backed scope before querying or changing PostgreSQL records.
6. For a CSV upload, FastAPI stores the original bytes privately, calculates SHA-256, creates a report and queues a PostgreSQL job.
7. The worker parses the CSV and writes validated readings and row-level errors to PostgreSQL.
8. The supervisor can request a demonstration assessment. The API returns explicit uncertainty and expert-review warnings.
9. A proposal must be submitted and decided by a Government Officer in the relevant location. The proposal creator cannot approve their own proposal.
10. Approved work can be routed to an authorised facility and allocated to an eligible worker. The database partial unique indexes prevent a worker or task from having multiple open assignments.

## 9. Useful API routes

| Purpose | Endpoint |
|---|---|
| Login / refresh / logout | `/auth/login`, `/auth/refresh`, `/auth/logout` |
| Admin users / locations / facilities | `/admin/users`, `/admin/locations`, `/admin/facilities` |
| Waste registration and list | `POST /waste`, `GET /waste` |
| Inspections and samples | `/inspections`, `/inspections/{id}/samples` |
| XRF/Raman CSV | `POST /scans/upload-csv`, `GET /jobs/{id}`, `GET /scans/{id}/results` |
| Assessment / proposal | `/assessments`, `/proposals` |
| Government approval | `/approvals/pending`, `/approvals/{id}` |
| Facility routing | `/facilities`, `/facility-requests` |
| Worker allocation / tasks | `/tasks/allocate`, `/tasks/my` |
| Evidence and complaints | `/evidence/upload`, `/evidence/pending`, `/complaints` |
| Reports and notifications | `/reports`, `/notifications` |

All API paths are under `/api/v1`. The Swagger page documents request schemas.

## 10. Password recovery

The password-reset request endpoint is deliberately non-enumerating. Email delivery is not configured in this build. For local account recovery, an authorised operator can run:

```powershell
python scripts/issue_password_reset.py
```

Deliver the one-time token to the account owner through a verified private channel. Complete the reset through `POST /api/v1/auth/password-reset/complete`. Do not paste reset tokens into chat, tickets or source control.

## 11. Demo sample data

The original sample files are in `docs/samples/`:

- `xrf_valid.csv`
- `xrf_invalid.csv`
- `raman_valid.csv`

Create a waste lot, an inspection and matching sample references (`S-001`, `S-002`, `S-003`) before uploading the corresponding CSV. The valid XRF and Raman files should process; the invalid XRF file should be rejected with row-level errors. The exact results still need to be verified against a running PostgreSQL instance.

## 12. Security and production checklist

Before any real deployment:

- Use HTTPS, secure cookies and a secrets manager.
- Replace local PostgreSQL credentials and signing keys.
- Add a production-grade distributed rate limiter and monitoring. The included login attempt limiter is process-local and is not sufficient for a multi-instance deployment.
- Configure an approved email provider for reset and notification delivery.
- Review MFA provisioning, account recovery and key rotation operationally.
- Have a qualified expert validate rules against the latest applicable Indian rules and amendments.
- Have a qualified expert review and approve all safety instructions and translations.
- Add malware scanning and production private object storage with signed URLs.
- Configure backups and perform a restore test.
- Complete role/location, concurrency, upload, workflow and browser tests against PostgreSQL.
- Review all endpoints, permission mappings and audit coverage before production.

## 13. Current implementation limits

This is a substantial development baseline, not yet a production-certified complete release. Some Phase Guide items still require implementation or live integration testing: some department/facility-user/worker-qualification administration screens, complete multi-language coverage and human review, full facility transfer/certificate workflow, PDF certificate generation, PDF OCR, EXIF GPS extraction, email notifications, production object storage, malware scanning, complete complaint/notification screens, and exhaustive wrong-role/wrong-location/concurrency tests. See `PROGRESS.md` for the current status and actual test results.
