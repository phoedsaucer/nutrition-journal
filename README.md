# Nutrition Journal
Static application for GitHub Pages. Data is never committed, logged in analytics or uploaded to GitHub. Google OAuth uses only the per-file `drive.file` scope. The first successful login creates a private spreadsheet named **Дневник питания — Nutrition Journal** with tabs Entries and Settings. Photos are resized to JPEG in the browser, stripped of original metadata, and saved as private Google Drive files; the Sheet stores IDs, not public URLs.

## Configure Google login
1. Create a Google Cloud project (no billing required for this app).
2. Enable Google Drive API and Google Sheets API.
3. Google Auth Platform > Branding, provide app name and support email; Audience: External, testing, add the intended user's email as a test user. Use only scope https://www.googleapis.com/auth/drive.file.
4. Clients > create OAuth client ID > Web application > Authorized JavaScript origins: `https://phoedsaucer.github.io` (without a path). No client secret is needed or committed, no redirect URI for the GIS popup token flow.
5. Copy only the client ID into config.js (`GOOGLE_CLIENT_ID`). Make sure the Google consent screen uses the official authorized domain instructions if required.
6. Open GitHub Pages, log in, then verify private Drive file access, manual add/edit/delete, optional photo and the companion assistant's Google Sheets access. Until configured, demo only; no live storage.

## Data layout
Entries A:N: ID, ISO local date, title, meal, total kcal, grams, protein, fat, carbs, estimate, note, Google Drive photo file ID, created timestamp, deleted. Append new entries with stable UUIDs and RAW values. Edit by ID (lookup fresh row). Remove by marking N TRUE. Photo files remain private in Drive even if a diary record is deleted. Settings B2 is daily target (default 1800). Avoid storing formulas or authentication data in cells. Do not populate with foods merely proposed or ordered.

`npm test`: mocked Google API requests and demo tests; actual OAuth and live Google storage require client configuration and a successful login.
