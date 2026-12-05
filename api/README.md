# MAHIM FESHON API

Private owner API for password login, one-time email OTP reset, one-time phone pairing and shop-data sync.

## Required Render environment variables
- DATABASE_URL (Render Postgres internal URL)
- JWT_SECRET (random 32+ byte secret)
- SETUP_SECRET (one-time owner initialization secret)
- SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS, SMTP_FROM

Owner email is fixed to tasib945537@gmail.com. OTPs are random six-digit values, expire after five minutes, are stored as SHA-256 hashes, are single-use, and allow at most five attempts. New OTP invalidates previous OTPs.

## First setup
POST /api/setup with { "setupSecret": "...", "password": "..." } once. Use a unique password of at least 12 characters. Then remove/rotate SETUP_SECRET in the Render environment. Never commit secrets.

## Device pairing
Owner logs into the website and requests POST /api/pair/code. The code expires in five minutes and is single-use. App redeems POST /api/pair/redeem and stores returned token securely. Revoke devices using the owner-only /api/devices endpoints.

## Data
Shop data is stored as one JSON document in PostgreSQL. Keep regular database backups. Render free Postgres instances are temporary and expire; upgrade to a paid persistent database before relying on it for permanent shop records.
