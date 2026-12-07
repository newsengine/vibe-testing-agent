# Test plan (run locally with `wrangler dev`, then against production)
1. GET / → 200, HTML contains the waitlist form (`id="wl"`), "Private beta".
2. POST /api/waitlist valid fake email (waitlist-test+1@example.com) → 200 ok; row exists in export.
3. Same email again → 200 "already on the list"; still exactly one row.
4. Invalid email → 400.
5. Honeypot filled → 200 (silent) and NO row stored.
6. Per-IP rate limit (local only; production would burn the limit for the tester IP) → 429 after 5 hits/10 min.
7. Old routes /api/scan, /api/checkout, /api/stripe/webhook (POST), /dashboard, /login, /api/auth/callback → 503 "paused".
8. GET /admin/waitlist.csv without token → 401; wrong token → 401; correct token → 200 CSV.
9. Cross-origin POST (Origin: https://evil.example) → 403.
10. Production only: live worker code contains no `sk_live_`, `whsec_` or WorkOS `sk_a2V5X` string (fingerprint/prefix check, no printing).
11. Cleanup: delete only the test row(s) (waitlist-test+*@example.com).
