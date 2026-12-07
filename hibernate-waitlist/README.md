# VibeTesting Agent: hibernated landing page and waitlist

The hosted product at vibetestingagent.com is paused. This folder is the minimal Cloudflare Worker that replaced it: a landing page, a waitlist form stored in D1, and a token-protected CSV export. Scanning, checkout, billing webhooks and sign-in are switched off.

- `src/index.js`: the whole Worker (no dependencies).
- `migrations/`: D1 schema (`waitlist`, `rate_limit`).
- `wrangler.jsonc`: deploy config. Secrets: `ADMIN_TOKEN` (required for the export), `SLACK_WEBHOOK_URL` (optional; posts new sign-ups to a Slack incoming webhook).
- `TEST_PLAN.md`, `run_tests.sh`: checks to run against `wrangler dev` or production.

Export: `curl -H "Authorization: Bearer $ADMIN_TOKEN" https://vibetestingagent.com/admin/waitlist.csv`

Deploy: `npx wrangler d1 migrations apply WAITLIST_DB --remote && npx wrangler deploy --secrets-file <file with ADMIN_TOKEN=...>`. Never commit the secrets file.
