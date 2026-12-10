# EventPass - Christmas Ball 2026

Live ticketing app for the Christmas Ball (guest registration, UPI payment capture, staff verification, QR gate check-in).

## What’s included
- Guest flow: register -> pay via UPI/QR -> receive ticket code/QR -> find ticket.
- Staff desk (PIN-protected): dashboard, guest list, confirm/revoke, scanner check-in, settings/export.
- Backend: Express API (`server.js`) with rate limits, helmet security headers, and server-side QR generation.
- Storage: Supabase Postgres (recommended, persistent/live) with local JSON fallback for quick local dev.
- Deploy-ready for Vercel (`api/index.js`, `vercel.json`).

## Setup

1. Install deps
```bash
npm install
```

2. Create env
```bash
cp .env.example .env
```
Set at least:
- `STAFF_PIN` (6+ chars, required)
- `UPI_ID`
- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY` (or `SUPABASE_SERVICE_ROLE_KEYS` / `API_KEYS` as comma-separated list for rotation)

3. Supabase (recommended)
- Create a Supabase project.
- Run `supabase/schema.sql` in the Supabase SQL editor.
- Use the **service role key** on the server only (never in browser). RLS is enabled with no public policies.

4. Run
```bash
npm start
```
Open `http://localhost:3000`.

## Security notes (important)
- Staff auth uses server-side PIN check + expiring session token; PIN is never stored client-side.
- API has rate limiting, helmet headers, and strict input validation.
- Tickets/QRs are generated server-side and stored in DB; scan/check-in is verified server-side (no client-only trust).
- Supabase uses service-role key on server only; tables have RLS enabled and no anon policies.
- `API_KEYS` / `SUPABASE_SERVICE_ROLE_KEYS` supports comma-separated key rotation (server picks next key per request). Keep real keys in env/hosting secrets only.
- Do not commit `.env`. Rotate any keys that were shared in chat/logs.

## Vercel
- Import repo in Vercel.
- Add env vars (`STAFF_PIN`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `UPI_ID`, etc.).
- Deploy. `vercel.json` routes `/api/*` to the server function.

## QR / data
- Every ticket gets a unique token + server-generated QR (`qr_data`) saved with the ticket record.
- Staff dashboard reads live DB state; scanner updates check-in status in DB so all devices see the same state.
