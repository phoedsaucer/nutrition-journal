# Nutrition Journal

Static GitHub Pages frontend and separate Cloudflare Worker + D1 data API. Personal content never goes into GitHub. All accounts are invitation-only and each account's data and photos are scoped by the server's authenticated account ID. The owner may issue a one-use invitation to a different person; the owner cannot read that person's records from the app. The owner's separate assistant access is scoped to the owner's entries and cannot read photos or invite users.

## Authentication
The browser derives a key from the password with per-user random salt and PBKDF2-SHA256 (600,000 iterations), sends only that credential over HTTPS; the server stores SHA-256 of the derived value, not passwords or the reusable derived value. Login attempts are limited by username and IP. Session tokens are random, hashed in the DB and revocable. Browser token is kept in memory (reload requires sign-in); no credentials in GitHub or browser local storage. Use a password manager and a unique password of at least 15 characters. Invitation codes are random, single-use, time-limited and stored hashed. Admin recovery requires deliberate action; no insecure password reset endpoint.

## Data
D1 free tier; photos compressed to JPEG in the browser (300 KB maximum), stored in private per-owner rows. The Worker has no public photo links. Images are limited per account to protect the DB quota. User-selected deletions clear the entry; photo management is available separately in backend administration while preserving other accounts. Server uses validated fields and parameterized SQL.

## Deploy
Configure a dedicated Cloudflare Worker with a D1 binding named `DB`. Apply backend/schema.sql to the dedicated DB. Do not add credentials or actual account IDs to this repository. Configure the API endpoint in config.js. Create initial owner invitation and assistant key hashes through the database admin console. Never commit their plaintext. Frontend origin is fixed in backend/worker.js. Deploy frontend from main on GitHub Pages.

`npm test` and `node backend/test.mjs`: isolated tests; production tests cover invitation, incorrect login, entries/photo/goal isolation, mutations and logout. No real data is used in tests.
