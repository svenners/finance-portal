import { Router } from "express";
import { config } from "../config.js";
import { getDb } from "../db.js";
import { isTrustedSubdomainHost, resolveSessionUser, safeNextUrl } from "../middleware.js";

export const forwardAuthRouter = Router();

function isApiRequest(forwardedUri: string, acceptHeader: string): boolean {
  if (forwardedUri.includes("/api/")) return true;
  if (acceptHeader && !acceptHeader.includes("text/html")) return true;
  return false;
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildLoginRedirect(forwardedHost: string, forwardedUri: string): string {
  const cleanHost = forwardedHost.trim().toLowerCase().split(":")[0];
  let portalHost = "";
  if (config.portalUrl) {
    try {
      portalHost = new URL(config.portalUrl).hostname.toLowerCase();
    } catch {
      portalHost = "";
    }
  }

  const isCrossSubdomain =
    Boolean(config.portalUrl) &&
    Boolean(cleanHost) &&
    cleanHost !== portalHost &&
    isTrustedSubdomainHost(cleanHost);

  if (isCrossSubdomain) {
    const safePath = safeNextUrl(forwardedUri);
    const fullNext = safeNextUrl(`https://${cleanHost}${safePath}`);
    return `${config.portalUrl}/login?next=${encodeURIComponent(fullNext)}`;
  }

  const nextTarget = encodeURIComponent(safeNextUrl(forwardedUri));
  return `/login?next=${nextTarget}`;
}

forwardAuthRouter.get("/forward-auth", (req, res) => {
  const forwardedUri = String(req.headers["x-forwarded-uri"] || "/");
  const forwardedHost = String(req.headers["x-forwarded-host"] || "");
  const accept = String(req.headers["accept"] || "");
  const apiReq = isApiRequest(forwardedUri, accept);

  // Determine target app slug from ?app=<slug> or first URL path segment
  const queryApp = typeof req.query.app === "string" ? req.query.app.trim().toLowerCase() : "";
  const pathSegment = forwardedUri.split("?")[0].split("/").filter(Boolean)[0]?.toLowerCase() || "";
  const appSlug = queryApp || pathSegment;

  const user = resolveSessionUser(req);
  if (!user) {
    if (apiReq) {
      res.status(401).json({ error: "Authentication required" });
      return;
    }
    res.redirect(302, buildLoginRedirect(forwardedHost, forwardedUri));
    return;
  }

  if (!appSlug) {
    res.status(400).json({ error: "Missing target app identifier" });
    return;
  }

  const db = getDb();
  const roleRow = db
    .prepare("SELECT role FROM user_app_roles WHERE user_id = ? AND app_slug = ?")
    .get(user.id, appSlug) as { role: string } | undefined;

  if (!roleRow) {
    if (apiReq) {
      res.status(403).json({
        error: `Access denied: your account does not have permission to access '${appSlug}'.`,
      });
      return;
    }
    const portalHome = config.portalUrl ? `${config.portalUrl}/` : "/";
    res
      .status(403)
      .type("html")
      .send(`<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Access Denied — Charlton Shaw Finance</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #f8faf7; color: #1a1d17; display:flex; align-items:center; justify-content:center; min-height:100vh; margin:0; padding:1rem; }
    .card { background:#fff; border:1px solid #d4ddd2; border-radius:16px; padding:2rem; max-width:440px; text-align:center; box-shadow:0 4px 20px rgba(0,0,0,.04); }
    h1 { margin:0 0 .5rem; font-size:1.35rem; color:#2f5c40; }
    p { color:#55635a; font-size:.92rem; line-height:1.5; }
    a { display:inline-block; margin-top:1rem; padding:.65rem 1.25rem; background:#2f5c40; color:#fff; text-decoration:none; border-radius:10px; font-weight:600; font-size:.9rem; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Access Denied</h1>
    <p>Signed in as <strong>${escapeHtml(user.email)}</strong>, but your account does not have permission to access <strong>/${escapeHtml(appSlug)}</strong>.</p>
    <p>Ask an administrator to grant you access in the Finance Portal.</p>
    <a href="${escapeHtml(portalHome)}">Return to Finance Portal</a>
  </div>
</body>
</html>`);
    return;
  }

  // Authorized — emit trusted headers for Caddy copy_headers
  res.setHeader("X-Auth-User-Id", user.id);
  res.setHeader("X-Auth-User-Email", user.email);
  res.setHeader("X-Auth-User-Name", user.name);
  res.setHeader("X-Auth-User-Role", roleRow.role);
  res.setHeader("X-Auth-Is-Admin", user.isAdmin ? "true" : "false");
  res.status(200).end();
});
