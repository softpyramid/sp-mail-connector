import { PAGE_CSS } from "./css.js";

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function renderPage(options: {
  instanceName: string;
  title: string;
  body: string;
  privacyUrl?: string | null;
}): string {
  const brand = escapeHtml(options.instanceName);
  const title = escapeHtml(options.title);
  const privacy = options.privacyUrl
    ? `<p class="footer"><a href="${escapeHtml(options.privacyUrl)}">Privacy</a></p>`
    : "";
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width, initial-scale=1"/>
<title>${title} · ${brand}</title>
<style>${PAGE_CSS}</style>
</head>
<body>
<main class="wrap">
  <h1 class="brand">${brand}</h1>
  ${options.body}
  ${privacy}
</main>
</body>
</html>`;
}
