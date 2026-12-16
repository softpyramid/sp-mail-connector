/** Inline CSS only — no external fonts, scripts, or CDNs. */
export const PAGE_CSS = `
:root {
  --bg0: #eef2f6;
  --bg1: #f7f9fc;
  --ink: #1a2332;
  --muted: #5b6b7c;
  --line: #c9d4e0;
  --accent: #245b8a;
  --accent-ink: #ffffff;
  --danger: #8a2f2f;
  --danger-bg: #f8ecec;
  --ok: #1f6b45;
  --ok-bg: #e8f5ee;
  --card: #ffffff;
  --focus: #3d7eb5;
  --radius: 10px;
  --shadow: 0 10px 30px rgba(26, 35, 50, 0.08);
  --font: "Segoe UI", "Helvetica Neue", Helvetica, Arial, sans-serif;
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  min-height: 100%;
  font-family: var(--font);
  color: var(--ink);
  background:
    radial-gradient(1200px 500px at 10% -10%, #d9e7f5 0%, transparent 55%),
    radial-gradient(900px 400px at 100% 0%, #e4edf6 0%, transparent 50%),
    linear-gradient(180deg, var(--bg1), var(--bg0));
}
body { line-height: 1.45; }
a { color: var(--accent); }
.wrap {
  width: min(720px, calc(100% - 2rem));
  margin: 2rem auto 3rem;
}
.brand {
  font-size: 1.65rem;
  font-weight: 700;
  letter-spacing: -0.02em;
  margin: 0 0 0.35rem;
}
.lede { color: var(--muted); margin: 0 0 1.25rem; }
.panel {
  background: var(--card);
  border: 1px solid var(--line);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  padding: 1.25rem 1.35rem;
}
.stack > * + * { margin-top: 0.9rem; }
label {
  display: block;
  font-size: 0.9rem;
  font-weight: 600;
  margin-bottom: 0.3rem;
}
input[type="text"],
input[type="email"],
input[type="password"],
input[type="number"],
select {
  width: 100%;
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 0.65rem 0.75rem;
  font: inherit;
  background: #fff;
  color: var(--ink);
}
input:focus, select:focus {
  outline: 2px solid var(--focus);
  outline-offset: 1px;
}
.row {
  display: grid;
  gap: 0.85rem;
  grid-template-columns: 1fr;
}
@media (min-width: 640px) {
  .row.two { grid-template-columns: 1fr 1fr; }
  .row.three { grid-template-columns: 2fr 1fr 1fr; }
}
.actions {
  display: flex;
  flex-wrap: wrap;
  gap: 0.65rem;
  align-items: center;
  margin-top: 1.1rem;
}
.btn {
  appearance: none;
  border: 0;
  border-radius: 8px;
  padding: 0.7rem 1rem;
  font: inherit;
  font-weight: 600;
  cursor: pointer;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
}
.btn-primary { background: var(--accent); color: var(--accent-ink); }
.btn-secondary {
  background: transparent;
  color: var(--accent);
  border: 1px solid var(--line);
}
.btn-danger { background: var(--danger); color: #fff; }
.alert {
  border-radius: 8px;
  padding: 0.75rem 0.9rem;
  border: 1px solid var(--line);
}
.alert-error { background: var(--danger-bg); color: var(--danger); border-color: #e2bcbc; }
.alert-ok { background: var(--ok-bg); color: var(--ok); border-color: #b9dfcb; }
.alert-warn { background: #fff7e8; color: #7a4d00; border-color: #efd3a0; }
.muted { color: var(--muted); font-size: 0.92rem; }
.hidden { display: none !important; }
.toggle {
  display: flex;
  gap: 0.55rem;
  align-items: center;
  font-weight: 600;
}
/* CSS-only reveal for optional SMTP login (no scripts). */
.smtp-toggle-box > .smtp-extra { display: none; }
.smtp-toggle-box > input[name="different_smtp"]:checked ~ .smtp-extra {
  display: grid;
  gap: 0.9rem;
}
.list {
  list-style: none;
  padding: 0;
  margin: 0;
}
.list li {
  border-top: 1px solid var(--line);
  padding: 0.9rem 0;
}
.list li:first-child { border-top: 0; padding-top: 0; }
.badge {
  display: inline-block;
  font-size: 0.75rem;
  font-weight: 700;
  padding: 0.15rem 0.45rem;
  border-radius: 999px;
  border: 1px solid var(--line);
  color: var(--muted);
}
.badge-attention {
  color: #7a4d00;
  border-color: #efd3a0;
  background: #fff7e8;
}
.outgoing-box {
  margin: 0.75rem 0;
  padding: 0.85rem;
  border: 1px solid var(--line);
  border-radius: 8px;
  background: #fafafa;
}
.outgoing-box.alert {
  margin: 0.75rem 0;
}
.footer {
  margin-top: 1.25rem;
  color: var(--muted);
  font-size: 0.85rem;
}
`.trim();
