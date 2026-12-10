# EventPass · Christmas Ball 2026

Registration, UPI payment review, QR tickets and gate check-in.

## Run
1. Install Node.js 22.9 or newer.
2. `npm install`
3. Copy `.env.example` to `.env` and set `STAFF_PIN` (6+ characters).
4. `npm start`, then open http://localhost:3000

## Layout
- `server.js` API and static file server
- `public/` the website (HTML, CSS, JS, image)
- `data/state.json` guest data (created at runtime, never committed)

## Deploy
Needs a Node host (GitHub Pages will not work). Build: `npm install`. Start: `npm start`.
Set `STAFF_PIN` in the host's environment, use HTTPS, and attach a persistent disk
(point `DATA_DIR` at it), or guest data is lost on restart. Run a single instance.
