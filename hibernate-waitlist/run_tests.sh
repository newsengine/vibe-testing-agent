#!/usr/bin/env bash
# usage: run_tests.sh BASE_URL [local]   (token read from file; never printed)
BASE=$1; MODE=${2:-prod}; TOK=$(cat ${ADMIN_TOKEN_FILE:?path to file containing the admin token})
pass=0; fail=0
chk(){ if [ "$2" = "$3" ]; then echo "PASS $1 ($2)"; pass=$((pass+1)); else echo "FAIL $1 (got $2, want $3)"; fail=$((fail+1)); fi; }
code(){ curl -s -o /tmp/vt_body -w '%{http_code}' "$@"; }
c=$(code $BASE/); chk "home 200" $c 200
grep -q 'id="wl"' /tmp/vt_body && chk "home has form" 1 1 || chk "home has form" 0 1
grep -qi 'private beta' /tmp/vt_body && chk "home says private beta" 1 1 || chk "home says private beta" 0 1
for s in sk_live_ whsec_ sk_a2V5X; do grep -q "$s" /tmp/vt_body && chk "home lacks $s" 1 0 || chk "home lacks $s" 0 0; done
J='content-type: application/json'
c=$(code -X POST $BASE/api/waitlist -H "$J" -d '{"email":"waitlist-test+1@example.com","name":"Test Person","app_url":"https://test-app.example.com"}'); chk "valid signup" $c 200
grep -q "on the list" /tmp/vt_body && chk "signup message" 1 1
c=$(code -X POST $BASE/api/waitlist -H "$J" -d '{"email":"Waitlist-Test+1@example.com"}'); chk "duplicate (case-insens.) ok" $c 200
grep -q "already on the list" /tmp/vt_body && chk "duplicate says already" 1 1 || chk "duplicate says already" 0 1
c=$(code -X POST $BASE/api/waitlist -H "$J" -d '{"email":"not-an-email"}'); chk "invalid email rejected" $c 400
c=$(code -X POST $BASE/api/waitlist -H "$J" -d '{"email":"waitlist-test+bot@example.com","company":"spam"}'); chk "honeypot silent 200" $c 200
c=$(code -X POST $BASE/api/waitlist -H "$J" -d '{"email":"waitlist-test+2@example.com","app_url":"javascript:alert(1)"}'); chk "bad app url rejected" $c 400
c=$(code -X POST $BASE/api/waitlist -H "$J" -H 'Origin: https://evil.example' -d '{"email":"waitlist-test+evil@example.com"}'); chk "cross-origin 403" $c 403
c=$(code -X POST $BASE/api/waitlist -H 'content-type: application/x-www-form-urlencoded' -d 'email=waitlist-test%2B3%40example.com&name=Form'); chk "no-JS form post 200" $c 200
for p in /api/scan /api/checkout /api/stripe/webhook /api/auth/callback; do c=$(code -X POST $BASE$p -d '{}'); chk "POST $p paused" $c 503; done
for p in /dashboard /login /checkout /api/projects; do c=$(code $BASE$p); chk "GET $p paused" $c 503; done
c=$(code $BASE/admin/waitlist.csv); chk "export no token 401" $c 401
c=$(code -H "Authorization: Bearer wrong" $BASE/admin/waitlist.csv); chk "export wrong token 401" $c 401
c=$(code -H "Authorization: Bearer $TOK" $BASE/admin/waitlist.csv); chk "export with token 200" $c 200
n=$(grep -c 'waitlist-test+1@example.com' /tmp/vt_body); chk "test email exactly once in export" $n 1
grep -q 'waitlist-test+bot' /tmp/vt_body && chk "honeypot not stored" 1 0 || chk "honeypot not stored" 0 0
if [ "$MODE" = local ]; then
  for i in 1 2 3 4 5 6; do c=$(code -X POST $BASE/api/waitlist -H "$J" -d "{\"email\":\"waitlist-test+rl$i@example.com\"}"); done; chk "rate limit 429" $c 429
fi
echo "pass=$pass fail=$fail"
