# MAHIM FASHION

MAHIM FASHION is a private shop-management web app and Android app for Cosmetics and Shoes.

## Current features
- Quick multi-item checkout with discount, customer and payment method.
- Separate Cosmetics and Shoes product pages.
- Product create, edit, delete, price, cost, stock, weight and product image upload.
- Product details and item-level purchase/sales history.
- Purchase entries update stock and weighted-average purchase cost.
- Sales, purchase and expense history with date/month filters.
- Weekly, monthly, yearly and all-time reports; item-wise sales; CSV export.
- Full JSON backup and restore on the device.
- Owner login, one-time setup, password recovery by email OTP, device pairing and device revocation.
- PostgreSQL-backed cloud data with revision-checked uploads and cross-device polling.
- Installable PWA shell, offline local data entry, Bangla/English labels and light/dark themes.

## Deployment
The web app and API are served by the Render service. The Android app packages the same web interface using Capacitor and connects to the same API.

## First-time setup
1. Deploy the API with a PostgreSQL database.
2. Configure `DATABASE_URL`, `JWT_SECRET`, `SETUP_SECRET`, and SMTP variables in the hosting environment.
3. Open `/setup.html` once to create the owner account.
4. Sign in to the web app or Owner Portal.
5. Generate a pairing code in Owner Portal and pair the Android app.

Never share the owner password, setup secret, OTP, or device pairing code.

## Cloud sync and backup
- Data is saved locally first. A paired device uploads local changes to the shared server.
- Other signed-in/paired devices check for newer server revisions and apply them when they have no unsynced local edits.
- If both server and device have changes, automatic sync pauses to avoid silently overwriting either side. Download or Upload only after taking a full backup and deciding which copy should be kept.
- Keep periodic JSON backups. Local offline changes are not on the server until sync succeeds.

## Android APK
GitHub Actions workflow: `.github/workflows/android-apk.yml`. It builds a debug APK artifact on pushes affecting the web app or Android build configuration.

## Important limitations
The current app does not yet provide a full customer due ledger, barcode scanner, receipt printer, batch/expiry tracking, size/color variants, or line-item editing of completed transactions. Test cloud pairing and data sync on two devices with backup copies before relying on it for live shop accounts.
