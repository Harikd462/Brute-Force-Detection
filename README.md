<<<<<<< HEAD
# AuthSentry — Intelligent Account Takeover Detection & Response Platform

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask%203.x-lightgrey.svg)](https://flask.palletsprojects.com/)
[![SQLAlchemy](https://img.shields.io/badge/ORM-SQLAlchemy%202.x-red.svg)](https://www.sqlalchemy.org/)
[![Security](https://img.shields.io/badge/Security-Audit%20%26%20ATO%20Detection-green.svg)](#detection-mechanisms)
[![Tests](https://img.shields.io/badge/Tests-16%20Passed-brightgreen.svg)](#automated-testing)

AuthSentry is a high-performance, real-world inspired authentication security platform designed to detect **Account Takeover (ATO)** attempts, **brute-force attacks**, **distributed password spraying**, and **credential stuffing patterns** in real time.

---

## Table of Contents

1. [Project Overview](#project-overview)
2. [Real-World Problem Being Solved](#real-world-problem-being-solved)
3. [System Architecture](#system-architecture)
4. [Technologies Used](#technologies-used)
5. [Database Design](#database-design)
6. [Detection Mechanisms](#detection-mechanisms)
7. [Explainable Risk Scoring Engine](#explainable-risk-scoring-engine)
8. [REST API Documentation](#rest-api-documentation)
9. [Installation & Local Setup](#installation--local-setup)
10. [Docker & Containerized Deployment](#docker--containerized-deployment)
11. [Automated Testing](#automated-testing)
12. [Known Limitations](#known-limitations)
13. [Future Development Roadmap (Phase 2 Preview)](#future-development-roadmap-phase-2-preview)

---

## Project Overview

Modern web applications are under constant assault by automated botnets conducting account takeovers (ATO). Attackers leverage leaked credential dumps, automated dictionaries, and proxy rotation networks to compromise user accounts.

AuthSentry provides the security telemetry and algorithmic detection needed to identify these attacks **as they happen**, without relying on black-box heuristics or fragile manual review.

### Key Capabilities in Phase 1 (Foundation):
- **Hardened Authentication Engine**: Constant-time responses, protection against user enumeration, and cryptographic password hashing.
- **Universal Event Telemetry**: Every authentication attempt (successful or failed, registered account or non-existent target) is ingested with client IP, user agent, and timestamp.
- **Explainable Rule-Based Detection Engine**: Real-time detection of brute-force attacks, horizontal password spraying, and suspicious successful logins.
- **Explainable Risk Scoring**: Deterministic 0–100 risk score with human-readable contributing factors.
- **Role-Based Access Control (RBAC)**: Fine-grained separation of privileges between `USER` and `ADMIN` roles.
- **Auditable Security API**: Endpoints for querying events, viewing security alerts, updating investigation statuses, and aggregating platform security summaries.

---

## Real-World Problem Being Solved

| Attack Vector | Attacker Strategy | How AuthSentry Detects It |
| :--- | :--- | :--- |
| **Brute-Force Attack** | Rapidly guessing hundreds of passwords against a high-value account (e.g. `admin`, `ceo`). | Tracks failed attempts per username within sliding time windows (e.g., 5 failures in 5 min). |
| **Password Spraying** | Trying 1 or 2 common passwords (e.g. `Summer2024!`) across thousands of distinct accounts to evade per-account lockouts. | Tracks unique accounts targeted from a single IP address (e.g., 10 failures across ≥5 distinct accounts in 5 min). |
| **Credential Stuffing / ATO Breakthrough** | Automated botnet attempts breached combinations until one succeeds. | Identifies successful authentication immediately preceded by a suspicious burst of failures on that account. |
| **Username Enumeration** | Probing login endpoints to distinguish existing accounts from non-existent accounts based on error messages or response timing. | Issues identical generic error messages (`"Invalid username or password."`) and logs events regardless of user existence. |

---

## System Architecture

```mermaid
flowchart TD
    Client[Client / Attacker / User] -->|POST /api/auth/login| Limiter[Flask-Limiter / Rate Limiter]
    Limiter --> AuthRoutes[Auth Routes Blueprint]
    
    subgraph Core Services
        AuthRoutes --> AuthService[Authentication Service]
        AuthService --> EventCollector[Event Collector]
        EventCollector --> DB[(PostgreSQL / SQLite)]
        EventCollector --> DetectionEngine[Threat Detection Engine]
        DetectionEngine -->|Rule A: Brute Force| SecurityAlerts[(Security Alerts DB)]
        DetectionEngine -->|Rule B: Password Spray| SecurityAlerts
        DetectionEngine -->|Rule C: Suspicious Success| SecurityAlerts
    end
    
    subgraph Security Operations
        Admin[Security Administrator] -->|GET /api/security/*| SecurityRoutes[Security Routes Blueprint]
        SecurityRoutes --> RBAC{Role == ADMIN?}
        RBAC -->|Yes| RiskEngine[Explainable Risk Engine]
        RBAC -->|Yes| SecurityAlerts
        RBAC -->|No| Reject[403 Forbidden]
    end
```

---

## Technologies Used

- **Language**: Python 3.11 / 3.12 / 3.13
- **Framework**: Flask 3.x
- **Database & ORM**: PostgreSQL (production/docker) & SQLite (zero-config local dev), queried through modern SQLAlchemy 2.x
- **Password Security**: Werkzeug cryptographic password hashing (salted scrypt / pbkdf2:sha256)
- **Rate Limiting**: Flask-Limiter with Redis backing or in-memory fallback
- **Containerization**: Docker & Docker Compose
- **Testing**: Pytest

---

## Database Design

AuthSentry utilizes an optimized relational schema with database-level indexes on high-velocity query columns (`timestamp`, `ip_address`, `username_attempted`, `alert_type`, `login_result`).

```mermaid
erDiagram
    USERS ||--o{ AUTH_EVENTS : "triggers"
    USERS {
        int id PK
        string username UK "Indexed"
        string email UK "Indexed"
        string password_hash
        string role "USER or ADMIN"
        string account_status "ACTIVE, LOCKED, SUSPENDED"
        datetime created_at
    }
    AUTH_EVENTS {
        int id PK
        int user_id FK "Nullable, OnDelete SET NULL"
        string username_attempted "Indexed"
        string ip_address "Indexed"
        datetime timestamp "Indexed"
        string login_result "SUCCESS or FAILURE, Indexed"
        string user_agent
    }
    SECURITY_ALERTS {
        int id PK
        string alert_type "BRUTE_FORCE, PASSWORD_SPRAYING, SUSPICIOUS_LOGIN, Indexed"
        string severity "LOW, MEDIUM, HIGH, CRITICAL, Indexed"
        string related_ip "Indexed"
        string related_account "Indexed"
        text description
        datetime timestamp "Indexed"
        string investigation_status "OPEN, INVESTIGATING, RESOLVED, FALSE_POSITIVE"
    }
```

---

## Detection Mechanisms

The detection engine (`app/services/detection_engine.py`) operates synchronously upon ingestion of authentication events:

### 1. Brute-Force Detection (`BRUTE_FORCE`)
- **Condition**: Triggers when an account experiences $\ge 5$ failed login attempts within 5 minutes (`BRUTE_FORCE_THRESHOLD = 5`, `BRUTE_FORCE_WINDOW_MINUTES = 5`).
- **Severity**: `HIGH`
- **Explanation Example**:
  > *"Brute-force attack suspected: 5 failed login attempts against account 'alice' within 5 minutes from source IP 198.51.100.25."*

### 2. Password Spraying Detection (`PASSWORD_SPRAYING`)
- **Condition**: Triggers when a single source IP executes $\ge 10$ failed attempts across $\ge 5$ distinct accounts within 5 minutes (`SPRAYING_THRESHOLD_ATTEMPTS = 10`, `SPRAYING_THRESHOLD_ACCOUNTS = 5`, `SPRAYING_WINDOW_MINUTES = 5`).
- **Severity**: `CRITICAL`
- **Explanation Example**:
  > *"Password spraying suspected: 10 failed login attempts against 5 different accounts from source IP 203.0.113.88 within 5 minutes."*

### 3. Suspicious Successful Login (`SUSPICIOUS_LOGIN`)
- **Condition**: Triggers when a login succeeds immediately following $\ge 3$ failed attempts on that account within 15 minutes (`SUSPICIOUS_LOGIN_PRIOR_FAILURES = 3`, `SUSPICIOUS_LOGIN_WINDOW_MINUTES = 15`).
- **Severity**: `HIGH`
- **Explanation Example**:
  > *"Suspicious successful login detected: Successful authentication for account 'bob_smith' from IP 192.0.2.45 immediately following 3 failed login attempts within 15 minutes."*

---

## Explainable Risk Scoring Engine

The risk engine (`app/services/risk_engine.py`) evaluates account risk on a transparent **0 to 100** scale:

$$\text{Risk Score} = \min(100, \sum \text{Contributing Factors})$$

| Factor | Trigger Condition | Points |
| :--- | :--- | :--- |
| **High Failure Velocity** | $\ge 5$ failed attempts in the last 15 minutes | **+40 pts** |
| **Moderate Failure Velocity** | 3–4 failed attempts in the last 15 minutes | **+25 pts** |
| **Recent Failed Login** | 1–2 failed attempts in the last 15 minutes | **+10 pts** |
| **Sustained Daily Failures** | $> 10$ failed attempts in the last 24 hours | **+20 pts** |
| **Active Brute-Force Alerts** | Per recorded `BRUTE_FORCE` alert in last 24h | **+25 pts** (up to 50) |
| **Password Spray Target** | Account targeted in a `PASSWORD_SPRAYING` campaign | **+20 pts** |
| **Suspicious Success Incident** | Account experienced a `SUSPICIOUS_LOGIN` event | **+35 pts** |
| **Account State** | Account status is `LOCKED` or `SUSPENDED` | **+20 pts** |

### Risk Tiers
- **0 – 29**: `LOW` (Normal operations)
- **30 – 59**: `MEDIUM` (Elevated monitoring recommended)
- **60 – 84**: `HIGH` (Active attack pattern detected)
- **85 – 100**: `CRITICAL` (Immediate intervention recommended)

---

## REST API Documentation

### Authentication Endpoints

#### 1. Register User
`POST /api/auth/register`

**Request:**
```json
{
  "username": "alice_sec",
  "email": "alice@example.com",
  "password": "StrongPassword123!",
  "role": "USER"
}
```

**Response (`201 Created`):**
```json
{
  "message": "User registered successfully.",
  "user": {
    "account_status": "ACTIVE",
    "created_at": "2026-11-26T17:15:00Z",
    "email": "alice@example.com",
    "id": 1,
    "role": "USER",
    "username": "alice_sec"
  }
}
```

#### 2. User Login
`POST /api/auth/login`

**Request:**
```json
{
  "username": "alice_sec",
  "password": "StrongPassword123!"
}
```

**Response (`200 OK`):**
```json
{
  "message": "Login successful.",
  "user": {
    "account_status": "ACTIVE",
    "created_at": "2026-11-26T17:15:00Z",
    "email": "alice@example.com",
    "id": 1,
    "role": "USER",
    "username": "alice_sec"
  },
  "alerts_triggered_on_login": 0
}
```

**Response on Failure (`401 Unauthorized`):**
```json
{
  "error": "Unauthorized",
  "message": "Invalid username or password."
}
```

#### 3. User Logout
`POST /api/auth/logout`

**Response (`200 OK`):**
```json
{
  "message": "Logged out successfully."
}
```

---

### Security Monitoring Endpoints (Admin Only)

All endpoints below require an active session belonging to a user with `role = "ADMIN"`. Non-admin requests receive `403 Forbidden`. Unauthenticated requests receive `401 Unauthorized`.

#### 4. List Authentication Events
`GET /api/security/events?page=1&per_page=10&result=FAILURE`

**Response (`200 OK`):**
```json
{
  "events": [
    {
      "id": 12,
      "ip_address": "198.51.100.25",
      "login_result": "FAILURE",
      "timestamp": "2026-11-26T17:20:15Z",
      "user_agent": "Mozilla/5.0 ...",
      "user_id": 1,
      "username_attempted": "alice_sec"
    }
  ],
  "pagination": {
    "page": 1,
    "per_page": 10,
    "total_items": 1,
    "total_pages": 1
  }
}
```

#### 5. List Security Alerts
`GET /api/security/alerts?severity=HIGH`

**Response (`200 OK`):**
```json
{
  "alerts": [
    {
      "id": 1,
      "alert_type": "BRUTE_FORCE",
      "severity": "HIGH",
      "related_account": "alice_sec",
      "related_ip": "198.51.100.25",
      "description": "Brute-force attack suspected: 5 failed login attempts against account 'alice_sec' within 5 minutes from source IP 198.51.100.25.",
      "timestamp": "2026-11-26T17:21:00Z",
      "investigation_status": "OPEN"
    }
  ],
  "pagination": {
    "page": 1,
    "per_page": 20,
    "total_items": 1,
    "total_pages": 1
  }
}
```

#### 6. Update Alert Status
`PATCH /api/security/alerts/1`

**Request:**
```json
{
  "investigation_status": "INVESTIGATING"
}
```

#### 7. Security Platform Summary
`GET /api/security/summary`

**Response (`200 OK`):**
```json
{
  "events_summary": {
    "total_events": 45,
    "successful_logins": 25,
    "failed_logins": 20,
    "failure_rate_percent": 44.44
  },
  "alerts_summary": {
    "total_alerts": 2,
    "open_alerts": 1,
    "by_severity": {
      "CRITICAL": 1,
      "HIGH": 1,
      "MEDIUM": 0,
      "LOW": 0
    },
    "by_type": {
      "BRUTE_FORCE": 1,
      "PASSWORD_SPRAYING": 1,
      "SUSPICIOUS_LOGIN": 0
    }
  }
}
```

#### 8. Account Risk Assessment
`GET /api/security/risk/alice_sec`

**Response (`200 OK`):**
```json
{
  "target_account": "alice_sec",
  "risk_score": 65,
  "risk_level": "HIGH",
  "contributing_factors": [
    "High failure velocity: 5 failed login attempts in the last 15 minutes (+40 pts)",
    "Brute-force attack alerts: 1 alert(s) in the last 24 hours (+25 pts)"
  ],
  "evaluated_at": "2026-11-26T17:22:52Z"
}
```

---

## Installation & Local Setup

### Prerequisites
- Python 3.11, 3.12, or 3.13 installed
- Git

### 1. Clone or Navigate to the Codebase
```bash
cd AuthSentry
```

### 2. Create and Activate Virtual Environment
```bash
# On Windows (PowerShell)
python -m venv venv
.\venv\Scripts\Activate.ps1

# On Linux / macOS
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Dependencies
```bash
pip install -r requirements.txt
```

### 4. Configure Environment
Copy the `.env.example` file:
```bash
cp .env.example .env
```
*(By default, AuthSentry will automatically create a local SQLite database `authsentry.db` so you can test immediately with zero external services required.)*

### 5. Initialize the Administrator Account
```bash
python run.py init-admin
```
Default credentials initialized:
- **Username**: `admin`
- **Password**: `AdminPass123!`

### 6. Run the Application
```bash
python run.py
```
The server will start listening at `http://127.0.0.1:5000`.

---

## Docker & Containerized Deployment

AuthSentry includes a production-ready `Dockerfile` and `docker-compose.yml` orchestrating PostgreSQL, Redis, and the Flask application.

```bash
# Build and start all services in detached mode
docker-compose up --build -d

# Verify all containers are running and healthy
docker-compose ps

# Initialize administrator account inside container
docker-compose exec authsentry-api python run.py init-admin

# View live application logs
docker-compose logs -f authsentry-api

# Tear down when done
docker-compose down -v
```

---

## Automated Testing

The project includes automated test coverage across all required scenarios using `pytest`:

```bash
pytest -v
```

### Verified Test Scenarios

| Test Case | Scenario Verified | Status |
| :--- | :--- | :---: |
| `test_password_hashing_verification` | Passwords never plaintext, unique salts, verified by check_password | **PASSED** |
| `test_successful_registration` | Valid registration returns 201 Created and persists sanitized user | **PASSED** |
| `test_registration_validation_errors` | Input validation for email format and password strength rules | **PASSED** |
| `test_successful_login` | Valid credentials establish session and log `SUCCESS` event | **PASSED** |
| `test_failed_login_wrong_password` | Incorrect password returns 401 and logs `FAILURE` event | **PASSED** |
| `test_failed_login_nonexistent_user` | Non-existent user returns generic 401 (anti-enumeration) & logs event | **PASSED** |
| `test_user_logout` | Session invalidation and session termination | **PASSED** |
| `test_brute_force_detection` | 5 failed attempts against one target triggers `BRUTE_FORCE` alert | **PASSED** |
| `test_password_spraying_detection` | 10 attempts across 5+ accounts triggers `PASSWORD_SPRAYING` alert | **PASSED** |
| `test_suspicious_successful_login` | Success after 3+ failures triggers `SUSPICIOUS_LOGIN` alert | **PASSED** |
| `test_legitimate_login_without_false_alerts` | Normal login behavior produces 0 false alerts | **PASSED** |
| `test_risk_score_clean_account` | Clean account evaluates to 0 pts (`LOW` risk level) | **PASSED** |
| `test_risk_score_with_failed_attempts_and_alerts` | Risk score calculates contributing factors transparently | **PASSED** |
| `test_risk_score_critical_level` | Aggressive attack telemetry correctly elevates score to `CRITICAL` | **PASSED** |
| `test_unauthorized_access_to_admin_endpoints` | Unauthenticated requests get 401; non-admin users get 403 | **PASSED** |
| `test_admin_access_to_security_endpoints` | Admin accesses events, alerts, summaries, patch status, risk APIs | **PASSED** |

---

## Known Limitations

- **Sliding Window Resolution**: Sliding window evaluations are currently executed via database aggregate queries upon incoming events. At hyperscale (>50,000 requests/sec), sliding window calculations would benefit from Redis sliding window sorted sets (`ZADD` / `ZRANGEBYSCORE`).
- **Distributed Correlation**: Detection currently correlates attacks by IP address and target account. Distributed botnets utilizing residential proxies across thousands of IPs require ASN and device fingerprint correlation.

---

## Future Development Roadmap (Phase 2 Preview)

The codebase has been architected specifically to support the upcoming Phase 2 features:

1. **React Security Operations Dashboard**: Interactive frontend for SOC analysts displaying live authentication heatmaps, event logs, and alert feeds.
2. **WebSocket Live Telemetry**: Server-Sent Events (SSE) or WebSockets for live streaming of authentication attempts.
3. **Automated Incident Response**:
   - Dynamic IP blocking / throttling upon `CRITICAL` alerts.
   - Automatic account lockouts with secure password reset tokens.
   - Forceful session revocation.
4. **Machine Learning Anomaly Baseline**: Unsupervised clustering (e.g. Isolation Forest) to establish normal baseline login hours, locations, and user-agent profiles.
5. **Geolocation & ASN Enrichment**: MaxMind GeoIP2 integration for impossible travel detection (e.g., login from New York followed 10 minutes later by London).
=======
# Brute-Force-Detection
>>>>>>> 1a24b222fe24ca744257c470642ec2dda15181c3
