# Local Reproduction & Security Verification Guide

## Overview
Reproducible local setup and security boundary verification workflow for the DBERT Internship Portal (`app.py`).

## Prerequisites
- Python 3.10+
- `pip` and `pytest`
- `curl`

## 1. Environment & Database Seeding
```bash
cp .env.example .env
pip install -r requirements.txt
python3 seed_local.py
```
Ensure `FLASK_DEBUG=true` is set in `.env` for local testing.

## 2. Start the Local Server
```bash
python3 app.py
```
The server listens on `http://127.0.0.1:5000`.

## 3. Security & Access Control Checks
1. **Production Guardrail Check:** Running `FLASK_DEBUG=false python3 app.py` with default `.env.example` secrets must refuse startup until strong `FLASK_SECRET_KEY` and `ADMIN_PASSWORD` values are set.
2. **Unauthenticated Route Isolation:** Verify protected dashboard routes reject unauthenticated requests:
   ```bash
   curl -i http://127.0.0
   ```
   Expected result: HTTP `302` redirect to sign-in or `401`/`403` unauthorized response.

## 4. Automated Test Verification
```bash
pytest
```
