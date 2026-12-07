// VibeTesting Agent: hibernated build. Serves a landing page + waitlist only.
// Bindings: WAITLIST_DB (D1). Secrets: ADMIN_TOKEN (required for export), SLACK_WEBHOOK_URL (optional).

const RATE_LIMIT_MAX = 5; // signups per IP per window
const RATE_WINDOW_SECONDS = 600;
const EMAIL_RE = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$/;

const PAUSED_PREFIXES = ['/api', '/dashboard', '/login', '/auth', '/callback', '/checkout', '/webhook', '/webhooks', '/stripe', '/scan', '/billing', '/share', '/mcp'];

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function secHeaders(extra = {}, nonce = '') {
  return {
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'strict-origin-when-cross-origin',
    'x-frame-options': 'DENY',
    'permissions-policy': 'camera=(), microphone=(), geolocation=()',
    'strict-transport-security': 'max-age=31536000',
    'content-security-policy': `default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; img-src 'self' data:`,
    ...extra,
  };
}

function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', ...extra },
  });
}

function nonce() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return btoa(String.fromCharCode(...b)).replace(/[^A-Za-z0-9]/g, '');
}

async function sha256Hex(s) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((x) => x.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  const ea = new TextEncoder().encode(a);
  const eb = new TextEncoder().encode(b);
  let diff = ea.length ^ eb.length;
  const n = Math.max(ea.length, eb.length);
  for (let i = 0; i < n; i++) diff |= (ea[i] || 0) ^ (eb[i] || 0);
  return diff === 0;
}

function clean(s, max) {
  return String(s ?? '').replace(/[\u0000-\u001f\u007f]/g, ' ').trim().slice(0, max);
}

function normaliseUrl(raw) {
  const s = clean(raw, 300);
  if (!s) return { ok: true, value: null };
  const withScheme = /^https?:\/\//i.test(s) ? s : 'https://' + s;
  try {
    const u = new URL(withScheme);
    if (!['http:', 'https:'].includes(u.protocol) || !u.hostname.includes('.')) return { ok: false };
    return { ok: true, value: u.toString().slice(0, 300) };
  } catch {
    return { ok: false };
  }
}

async function readBody(request) {
  const len = Number(request.headers.get('content-length') || 0);
  if (len > 4096) throw new Error('too_large');
  const text = await request.text();
  if (text.length > 4096) throw new Error('too_large');
  const ct = (request.headers.get('content-type') || '').toLowerCase();
  if (ct.includes('application/json')) return JSON.parse(text || '{}');
  if (ct.includes('application/x-www-form-urlencoded')) return Object.fromEntries(new URLSearchParams(text));
  throw new Error('bad_type');
}

async function handleSignup(request, env, ctx) {
  const url = new URL(request.url);
  const origin = request.headers.get('origin');
  if (origin && new URL(origin).host !== url.host) return json({ ok: false, error: 'Forbidden.' }, 403);

  let body;
  try {
    body = await readBody(request);
  } catch (e) {
    return json({ ok: false, error: e.message === 'too_large' ? 'That request was too large.' : 'Please send the form again.' }, e.message === 'too_large' ? 413 : 400);
  }

  const wantsHtml = (request.headers.get('content-type') || '').includes('x-www-form-urlencoded');
  const reply = (obj, status) => (wantsHtml ? landing(request, obj.ok ? { ok: true, message: obj.message } : { ok: false, message: obj.error }, status) : json(obj, status));

  // Honeypot: bots fill the hidden "company" field. Pretend success.
  if (clean(body.company, 50)) return reply({ ok: true, message: "You're on the list. We'll be in touch." }, 200);

  const email = clean(body.email, 320).toLowerCase();
  if (email.length > 254 || !EMAIL_RE.test(email) || email.split('@')[0].length > 64) {
    return reply({ ok: false, error: 'Please enter a valid email address.' }, 400);
  }
  const name = clean(body.name, 100) || null;
  const appUrl = normaliseUrl(body.app_url);
  if (!appUrl.ok) return reply({ ok: false, error: 'That app URL does not look right. Leave it blank or use a full link.' }, 400);

  const ip = request.headers.get('cf-connecting-ip') || 'unknown';
  const ipHash = (await sha256Hex('vta-waitlist:' + ip)).slice(0, 24);
  const bucket = Math.floor(Date.now() / 1000 / RATE_WINDOW_SECONDS);
  const rl = await env.WAITLIST_DB.prepare(
    'INSERT INTO rate_limit (ip_hash, bucket, hits) VALUES (?1, ?2, 1) ON CONFLICT(ip_hash, bucket) DO UPDATE SET hits = hits + 1 RETURNING hits'
  ).bind(ipHash, bucket).first();
  if (rl && rl.hits > RATE_LIMIT_MAX) {
    return reply({ ok: false, error: 'Too many sign-ups from your network. Please try again in a few minutes.' }, 429);
  }
  ctx.waitUntil(env.WAITLIST_DB.prepare('DELETE FROM rate_limit WHERE bucket < ?1').bind(bucket - 2).run().catch(() => {}));

  const res = await env.WAITLIST_DB.prepare('INSERT OR IGNORE INTO waitlist (email, name, app_url, ip_hash) VALUES (?1, ?2, ?3, ?4)')
    .bind(email, name, appUrl.value, ipHash).run();
  const isNew = (res.meta?.changes || 0) > 0;

  if (isNew && env.SLACK_WEBHOOK_URL) {
    const text = `New VibeTesting Agent waitlist signup: ${email}${appUrl.value ? ' (app: ' + appUrl.value + ')' : ''}`
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    ctx.waitUntil(
      fetch(env.SLACK_WEBHOOK_URL, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ text }) }).catch(() => {})
    );
  }
  return reply({ ok: true, message: isNew ? "You're on the list. We'll email you when the private beta opens." : "You're already on the list. We'll email you when the private beta opens." }, 200);
}

function csvCell(v) {
  let s = v == null ? '' : String(v);
  if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
  return '"' + s.replace(/"/g, '""') + '"';
}

async function handleExport(request, env) {
  const auth = request.headers.get('authorization') || '';
  const m = /^Bearer (.+)$/.exec(auth);
  if (!env.ADMIN_TOKEN || !m || !safeEqual(m[1], env.ADMIN_TOKEN)) {
    return new Response('Unauthorized', { status: 401, headers: { 'www-authenticate': 'Bearer', 'cache-control': 'no-store' } });
  }
  const { results } = await env.WAITLIST_DB.prepare('SELECT id, email, name, app_url, created_at FROM waitlist ORDER BY id').all();
  const lines = ['id,email,name,app_url,created_at'];
  for (const r of results) lines.push([r.id, r.email, r.name, r.app_url, r.created_at].map(csvCell).join(','));
  return new Response(lines.join('\r\n') + '\r\n', {
    headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="waitlist.csv"', 'cache-control': 'no-store' },
  });
}

const CSS = `
:root{--bg:#070a08;--panel:#0d120e;--edge:#1b271f;--ink:#d9e6da;--mut:#7f9585;--lime:#a9ef4f;--hi:#ff5f56}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--ink);font-family:"IBM Plex Sans",system-ui,-apple-system,"Segoe UI",sans-serif;line-height:1.55}
body:before{content:"";position:fixed;inset:0;z-index:-1;background:radial-gradient(1000px 560px at 80% -10%,rgba(169,239,79,.12),transparent 55%),radial-gradient(700px 500px at 0% 40%,rgba(80,140,255,.06),transparent 50%),radial-gradient(600px 400px at 50% 100%,rgba(60,120,80,.12),transparent 55%)}
.mono{font-family:"JetBrains Mono",ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
a{color:var(--lime)}
nav{border-bottom:1px solid var(--edge);background:rgba(7,10,8,.85);backdrop-filter:blur(8px);position:sticky;top:0}
.wrap{max-width:1000px;margin:0 auto;padding:0 20px}
nav .wrap{height:56px;display:flex;align-items:center;justify-content:space-between}
.brand{display:flex;align-items:center;gap:8px;font-weight:800;letter-spacing:-.02em}
.dot{width:10px;height:10px;border-radius:50%;background:var(--lime);box-shadow:0 0 14px var(--lime)}
.pill{display:inline-block;border:1px solid var(--edge);border-radius:999px;padding:4px 12px;font-size:11px;text-transform:uppercase;letter-spacing:.16em;color:var(--lime)}
header{padding:72px 0 32px}
h1{font-size:clamp(32px,6vw,60px);line-height:1.08;letter-spacing:-.02em;font-weight:800;margin:16px 0 0;max-width:820px}
h1 span{color:var(--lime)}
.lead{color:var(--mut);font-size:18px;max-width:680px;margin-top:20px}
.kick{font-size:12px;text-transform:uppercase;letter-spacing:.18em;color:var(--lime)}
.panel{background:var(--panel);border:1px solid var(--edge);border-radius:12px;padding:24px}
.signup{max-width:560px;margin-top:32px}
label{display:block;font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:var(--mut);margin:14px 0 6px}
input[type=email],input[type=text],input[type=url]{width:100%;background:rgba(0,0,0,.3);border:1px solid var(--edge);border-radius:8px;padding:11px 12px;color:var(--ink);font-size:15px;outline:none}
input:focus{border-color:var(--lime)}
.hp{position:absolute;left:-9999px;width:1px;height:1px;overflow:hidden}
button{margin-top:18px;background:var(--lime);color:#08120a;border:0;border-radius:8px;padding:12px 20px;font-weight:700;font-size:15px;cursor:pointer}
button:hover{filter:brightness(1.1)}button:disabled{opacity:.6;cursor:wait}
.msg{margin-top:14px;font-size:14px;min-height:20px}.msg.ok{color:var(--lime)}.msg.err{color:var(--hi)}
.small{color:var(--mut);font-size:13px;margin-top:12px}
section{padding:40px 0}
h2{font-size:clamp(22px,3.5vw,34px);margin:8px 0 0;font-weight:800}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:16px;margin-top:24px}
.grid .panel h3{margin:0 0 8px;font-size:16px}
.grid .panel p{margin:0;color:var(--mut);font-size:14px}
code{color:var(--ink)}
footer{border-top:1px solid var(--edge);padding:28px 0;margin-top:24px;color:var(--mut);font-size:13px}
`;

const JS = `
const f=document.getElementById('wl');const m=document.getElementById('msg');const b=f.querySelector('button');
f.addEventListener('submit',async e=>{e.preventDefault();m.className='msg';m.textContent='';b.disabled=true;
try{const d=Object.fromEntries(new FormData(f));
const r=await fetch('/api/waitlist',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(d)});
const j=await r.json();m.className='msg '+(j.ok?'ok':'err');m.textContent=j.ok?j.message:(j.error||'Something went wrong.');if(j.ok)f.reset();}
catch(_){m.className='msg err';m.textContent='Network error. Please try again.';}
b.disabled=false;});
`;

function landing(request, state, status = 200) {
  const n = nonce();
  const banner = state ? `<div id="msg" class="msg ${state.ok ? 'ok' : 'err'}" role="status">${esc(state.message)}</div>` : '<div id="msg" class="msg" role="status" aria-live="polite"></div>';
  const html = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VibeTesting Agent: security scanning for vibe-coded apps (private beta)</title>
<meta name="description" content="VibeTesting Agent points at your deployed app and tells you what is wrong: leaked API keys, exposed .env files, missing security headers and more. Private beta coming soon. Join the waitlist.">
<link rel="canonical" href="https://vibetestingagent.com/">
<meta property="og:title" content="VibeTesting Agent"><meta property="og:description" content="Security scanning for vibe-coded apps. Private beta coming soon. Join the waitlist.">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Ccircle cx='8' cy='8' r='5' fill='%23a9ef4f'/%3E%3C/svg%3E">
<style nonce="${n}">${CSS}</style></head>
<body>
<nav><div class="wrap"><a href="#top" class="brand mono" style="text-decoration:none;color:var(--ink)"><span class="dot"></span>vibetesting-agent</a><a href="#waitlist" class="pill mono" style="text-decoration:none">Join the waitlist</a></div></nav>
<header id="top"><div class="wrap">
<span class="pill mono">Private beta · coming soon</span>
<h1 class="mono">Point it at your app.<br><span>It tells you what is wrong.</span></h1>
<p class="lead">VibeTesting Agent is a security scanner built for apps made with AI coding tools. Give it a URL and it finds the mistakes attackers look for first, then tells you the one-line fix. We're running a small private beta. Leave your email and we'll let you in as spots open.</p>
<div class="panel signup" id="waitlist">
<form id="wl" method="post" action="/api/waitlist" enctype="application/x-www-form-urlencoded" novalidate>
<div class="kick mono">Join the waitlist</div>
<label for="email">Email (required)</label><input id="email" name="email" type="email" required maxlength="254" autocomplete="email" placeholder="you@example.com">
<label for="name">Name (optional)</label><input id="name" name="name" type="text" maxlength="100" autocomplete="name">
<label for="app_url">App URL (optional)</label><input id="app_url" name="app_url" type="text" maxlength="300" placeholder="https://your-app.example.com" inputmode="url">
<div class="hp" aria-hidden="true"><label for="company">Company</label><input id="company" name="company" type="text" tabindex="-1" autocomplete="off"></div>
<button type="submit">Request early access</button>
${banner}
<p class="small">We'll only use your email to tell you when the beta opens. No spam, and no sharing.</p>
</form></div>
</div></header>
<section id="checks"><div class="wrap">
<p class="kick mono">What it checks</p><h2 class="mono">The things vibe-coded apps get wrong</h2>
<div class="grid">
<div class="panel"><h3 class="mono">Leaked secrets</h3><p>API keys and tokens hiding in your JavaScript bundle, plus an exposed <code>.env</code> or <code>.git</code> folder.</p></div>
<div class="panel"><h3 class="mono">Security headers</h3><p>Missing or weak CSP, HSTS, framing and cookie protections, with the exact header to add.</p></div>
<div class="panel"><h3 class="mono">Open data</h3><p>Public endpoints and database rules that let strangers read or change data they should not see.</p></div>
<div class="panel"><h3 class="mono">Fix list for your AI</h3><p>A ranked P1/P2 report you can paste into Cursor, Claude or Codex so the fixes get made.</p></div>
</div></div></section>
<footer><div class="wrap">VibeTesting Agent · Private beta, coming soon.</div></footer>
<script nonce="${n}">${JS}</script>
</body></html>`;
  return new Response(html, { status, headers: secHeaders({ 'content-type': 'text/html; charset=utf-8', 'cache-control': state ? 'no-store' : 'public, max-age=300' }, n) });
}

function paused(request) {
  const wantsJson = new URL(request.url).pathname.startsWith('/api') || request.method !== 'GET';
  const msg = 'VibeTesting Agent is paused while we prepare the private beta.';
  if (wantsJson) return json({ error: 'paused', message: msg }, 503, { 'retry-after': '86400' });
  return new Response(msg, { status: 503, headers: { 'content-type': 'text/plain; charset=utf-8', 'retry-after': '86400', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method;

    try {
      if (path === '/api/waitlist') {
        if (method === 'POST') return await handleSignup(request, env, ctx);
        return json({ ok: false, error: 'Method not allowed.' }, 405, { allow: 'POST' });
      }
      if (path === '/admin/waitlist.csv') {
        if (method === 'GET') return await handleExport(request, env);
        return new Response('Method not allowed', { status: 405, headers: { allow: 'GET' } });
      }
      if (PAUSED_PREFIXES.some((p) => path === p || path.startsWith(p + '/'))) return paused(request);
      if (method === 'GET' || method === 'HEAD') {
        if (path === '/' || path === '/index.html') return landing(request, null);
        if (path === '/robots.txt') return new Response('User-agent: *\nAllow: /\nDisallow: /api/\nDisallow: /admin/\n', { headers: { 'content-type': 'text/plain' } });
        if (['/pricing', '/docs', '/legal', '/legal/privacy', '/legal/terms'].includes(path)) return Response.redirect(url.origin + '/', 302);
        return new Response('Not found', { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff' } });
      }
      return paused(request);
    } catch (e) {
      console.error('error', e && e.message);
      return json({ ok: false, error: 'Something went wrong. Please try again.' }, 500);
    }
  },
};
