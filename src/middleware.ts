import type { Request, Response, NextFunction } from "express";
import { config } from "./config.js";
import { getDb, type UserRow } from "./db.js";
import { hashSessionToken } from "./crypto.js";

export interface SessionUser {
  id: string;
  email: string;
  name: string;
  isAdmin: boolean;
  totpEnabled: boolean;
  sessionId: string;
}

declare global {
  namespace Express {
    interface Request {
      authUser?: SessionUser;
    }
  }
}

export function parseCookies(header?: string): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const value = part.slice(idx + 1).trim();
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
  }
  return cookies;
}

export function setSessionCookie(res: Response, token: string): void {
  res.cookie(config.cookieName, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: config.cookieSecure,
    maxAge: config.sessionMaxAgeMs,
    path: "/",
    ...(config.cookieDomain ? { domain: config.cookieDomain } : {}),
  });
}

export function clearSessionCookie(res: Response): void {
  res.cookie(config.cookieName, "", {
    httpOnly: true,
    sameSite: "lax",
    secure: config.cookieSecure,
    maxAge: 0,
    path: "/",
    ...(config.cookieDomain ? { domain: config.cookieDomain } : {}),
  });
}

export function resolveSessionUser(req: Request): SessionUser | null {
  const cookies = parseCookies(req.headers.cookie);
  const rawToken = cookies[config.cookieName];
  if (!rawToken) return null;

  const tokenHash = hashSessionToken(rawToken);
  const db = getDb();
  const row = db
    .prepare(
      `SELECT s.id AS session_id, s.expires_at, u.*
       FROM sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?`
    )
    .get(tokenHash) as (UserRow & { session_id: string; expires_at: string }) | undefined;

  if (!row) return null;

  if (new Date(row.expires_at).getTime() <= Date.now()) {
    db.prepare("DELETE FROM sessions WHERE id = ?").run(row.session_id);
    return null;
  }

  if (row.is_active !== 1) return null;

  return {
    id: row.id,
    email: row.email,
    name: row.name,
    isAdmin: row.is_admin === 1,
    totpEnabled: row.totp_enabled === 1,
    sessionId: row.session_id,
  };
}

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const user = resolveSessionUser(req);
  if (!user) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }
  req.authUser = user;
  next();
}

export function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const user = resolveSessionUser(req);
  if (!user) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }
  if (!user.isAdmin) {
    res.status(403).json({ error: "Administrator access required" });
    return;
  }
  req.authUser = user;
  next();
}

export function isTrustedSubdomainHost(host: string): boolean {
  const cleanHost = host.trim().toLowerCase().split(":")[0];
  if (!cleanHost) return false;
  const parent = config.cookieDomain.replace(/^\./, "").toLowerCase();
  if (!parent) return false;
  return cleanHost === parent || cleanHost.endsWith(`.${parent}`);
}

export function safeNextUrl(input: unknown): string {
  if (typeof input !== "string") return "/";
  const trimmed = input.trim();
  if (trimmed.startsWith("/") && !trimmed.startsWith("//") && !trimmed.includes("\\")) {
    return trimmed;
  }
  if (trimmed.startsWith("https://")) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" && isTrustedSubdomainHost(parsed.hostname)) {
        return parsed.toString();
      }
    } catch {
      return "/";
    }
  }
  return "/";
}

const rateBuckets = new Map<string, { count: number; resetAt: number }>();

export function rateLimit(maxAttempts = 20, windowMs = 15 * 60 * 1000) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const key = `${req.path}:${req.ip || req.socket.remoteAddress || "unknown"}`;
    const now = Date.now();
    const bucket = rateBuckets.get(key);
    if (!bucket || now > bucket.resetAt) {
      rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
      return next();
    }
    if (bucket.count >= maxAttempts) {
      res
        .status(429)
        .json({ error: "Too many attempts. Please wait a few minutes and try again." });
      return;
    }
    bucket.count += 1;
    next();
  };
}
