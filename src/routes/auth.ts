import crypto from "node:crypto";
import { Router, type Request } from "express";
import { z } from "zod";
import QRCode from "qrcode";
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type AuthenticationResponseJSON,
  type RegistrationResponseJSON,
} from "@simplewebauthn/server";
import { config } from "../config.js";
import { getDb, logAudit, type AppRow, type PasskeyRow, type UserRow } from "../db.js";
import {
  buildOtpAuthUri,
  decryptSecret,
  encryptSecret,
  generateSessionToken,
  generateTotpSecret,
  hashPassword,
  hashSessionToken,
  verifyPassword,
  verifyTotpCode,
} from "../crypto.js";
import {
  clearSessionCookie,
  rateLimit,
  requireAuth,
  resolveSessionUser,
  safeNextUrl,
  setSessionCookie,
} from "../middleware.js";

export const authRouter = Router();

const setupSchema = z.object({
  email: z.string().email().max(255),
  name: z.string().trim().min(1).max(120),
  password: z.string().min(10, "Password must be at least 10 characters").max(200),
});

const loginSchema = z.object({
  email: z.string().email(),
  password: z.string().min(1),
  totpCode: z.string().optional(),
  next: z.string().optional(),
});

const changePasswordSchema = z.object({
  currentPassword: z.string().min(1),
  newPassword: z.string().min(10, "New password must be at least 10 characters").max(200),
});

// Temporary in-memory pending 2FA secrets (per user, 10 min TTL)
const pendingTotp = new Map<string, { secret: string; expiresAt: number }>();

function createSession(userId: string, ip?: string, userAgent?: string): string {
  const db = getDb();
  const rawToken = generateSessionToken();
  const tokenHash = hashSessionToken(rawToken);
  const expiresAt = new Date(Date.now() + config.sessionMaxAgeMs).toISOString();

  db.prepare(
    `INSERT INTO sessions (id, user_id, token_hash, ip_address, user_agent, expires_at)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(
    `sess-${crypto.randomUUID()}`,
    userId,
    tokenHash,
    ip || null,
    userAgent ? userAgent.slice(0, 250) : null,
    expiresAt
  );

  db.prepare(
    "UPDATE users SET last_login_at = datetime('now'), updated_at = datetime('now') WHERE id = ?"
  ).run(userId);

  return rawToken;
}

authRouter.get("/me", (req, res) => {
  const db = getDb();
  const userCount = (
    db.prepare("SELECT COUNT(*) AS c FROM users").get() as { c: number }
  ).c;
  const user = resolveSessionUser(req);

  if (!user) {
    res.json({
      portalName: config.portalName,
      needsSetup: userCount === 0,
      authenticated: false,
      user: null,
      apps: [],
    });
    return;
  }

  const assignedApps = db
    .prepare(
      `SELECT a.slug, a.name, a.description, a.url_path, a.icon, r.role
       FROM user_app_roles r
       JOIN apps a ON a.slug = r.app_slug
       WHERE r.user_id = ? AND a.show_in_portal = 1
       ORDER BY a.sort_order ASC, a.name ASC`
    )
    .all(user.id) as Array<{
    slug: string;
    name: string;
    description: string;
    url_path: string;
    icon: string;
    role: string;
  }>;

  res.json({
    portalName: config.portalName,
    needsSetup: false,
    authenticated: true,
    user,
    apps: assignedApps,
  });
});

authRouter.post("/setup", rateLimit(10), (req, res) => {
  const db = getDb();
  const userCount = (
    db.prepare("SELECT COUNT(*) AS c FROM users").get() as { c: number }
  ).c;
  if (userCount > 0) {
    res.status(409).json({ error: "Initial setup is already complete. Please sign in." });
    return;
  }

  const parsed = setupSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid input" });
    return;
  }

  const cleanEmail = parsed.data.email.trim().toLowerCase();
  const userId = `u-${crypto.randomUUID()}`;
  const passwordHash = hashPassword(parsed.data.password);

  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, is_admin, is_active)
     VALUES (?, ?, ?, ?, 1, 1)`
  ).run(userId, cleanEmail, parsed.data.name, passwordHash);

  // Grant initial super admin highest role on all default apps
  const apps = db.prepare("SELECT * FROM apps").all() as unknown as AppRow[];
  const insertRole = db.prepare(
    "INSERT INTO user_app_roles (user_id, app_slug, role) VALUES (?, ?, ?)"
  );
  for (const app of apps) {
    const roles = JSON.parse(app.available_roles) as string[];
    const defaultAdminRole = roles.includes("owner")
      ? "owner"
      : roles.includes("admin")
        ? "admin"
        : roles[0] || "admin";
    insertRole.run(userId, app.slug, defaultAdminRole);
  }

  const token = createSession(userId, req.ip, req.headers["user-agent"]);
  setSessionCookie(res, token);
  logAudit({ id: userId, email: cleanEmail }, "setup_admin", cleanEmail);

  res.status(201).json({
    success: true,
    user: { id: userId, email: cleanEmail, name: parsed.data.name, isAdmin: true },
  });
});

authRouter.post("/login", rateLimit(20), (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: "Please enter a valid email and password." });
    return;
  }

  const cleanEmail = parsed.data.email.trim().toLowerCase();
  const db = getDb();
  const user = db
    .prepare("SELECT * FROM users WHERE email = ?")
    .get(cleanEmail) as UserRow | undefined;

  if (!user || !verifyPassword(parsed.data.password, user.password_hash)) {
    res.status(401).json({ error: "Invalid email or password." });
    return;
  }

  if (user.is_active !== 1) {
    res.status(403).json({ error: "This account has been disabled. Contact an administrator." });
    return;
  }

  if (user.totp_enabled === 1 && user.totp_secret) {
    if (!parsed.data.totpCode) {
      res.status(200).json({ requiresTotp: true });
      return;
    }
    const secret = decryptSecret(user.totp_secret);
    if (!verifyTotpCode(secret, parsed.data.totpCode)) {
      res.status(401).json({ error: "Invalid 6-digit authenticator code.", requiresTotp: true });
      return;
    }
  }

  const token = createSession(user.id, req.ip, req.headers["user-agent"]);
  setSessionCookie(res, token);
  logAudit({ id: user.id, email: user.email }, "login", user.email);

  res.json({
    success: true,
    redirectTo: safeNextUrl(parsed.data.next),
    user: {
      id: user.id,
      email: user.email,
      name: user.name,
      isAdmin: user.is_admin === 1,
    },
  });
});

authRouter.post("/logout", (req, res) => {
  const user = resolveSessionUser(req);
  if (user) {
    getDb().prepare("DELETE FROM sessions WHERE id = ?").run(user.sessionId);
    logAudit({ id: user.id, email: user.email }, "logout", user.email);
  }
  clearSessionCookie(res);
  res.json({ success: true });
});

authRouter.post("/change-password", requireAuth, (req, res) => {
  const parsed = changePasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid input" });
    return;
  }

  const db = getDb();
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.authUser!.id) as UserRow | undefined;

  if (!user || !verifyPassword(parsed.data.currentPassword, user.password_hash)) {
    res.status(401).json({ error: "Current password is incorrect." });
    return;
  }

  const newHash = hashPassword(parsed.data.newPassword);
  db.prepare(
    "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?"
  ).run(newHash, user.id);

  // Revoke other sessions
  db.prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?").run(
    user.id,
    req.authUser!.sessionId
  );

  logAudit({ id: user.id, email: user.email }, "change_password", user.email);
  res.json({ success: true });
});

authRouter.post("/2fa/setup", requireAuth, async (req, res) => {
  const secret = generateTotpSecret();
  pendingTotp.set(req.authUser!.id, {
    secret,
    expiresAt: Date.now() + 10 * 60 * 1000,
  });
  const otpauthUri = buildOtpAuthUri(secret, req.authUser!.email);
  const qrDataUrl = await QRCode.toDataURL(otpauthUri, { width: 220, margin: 1 });
  res.json({ secret, otpauthUri, qrDataUrl });
});

authRouter.post("/2fa/enable", requireAuth, (req, res) => {
  const code = String(req.body?.code || "");
  const entry = pendingTotp.get(req.authUser!.id);
  if (!entry || Date.now() > entry.expiresAt) {
    res.status(400).json({ error: "2FA setup expired. Please generate a new QR code." });
    return;
  }
  if (!verifyTotpCode(entry.secret, code)) {
    res.status(400).json({ error: "Invalid 6-digit code. Please check your authenticator app." });
    return;
  }

  const encrypted = encryptSecret(entry.secret);
  getDb()
    .prepare(
      "UPDATE users SET totp_secret = ?, totp_enabled = 1, updated_at = datetime('now') WHERE id = ?"
    )
    .run(encrypted, req.authUser!.id);
  pendingTotp.delete(req.authUser!.id);

  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "enable_2fa", req.authUser!.email);
  res.json({ success: true });
});

authRouter.post("/2fa/disable", requireAuth, (req, res) => {
  const password = String(req.body?.password || "");
  const db = getDb();
  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(req.authUser!.id) as UserRow | undefined;

  if (!user || !verifyPassword(password, user.password_hash)) {
    res.status(401).json({ error: "Password is incorrect." });
    return;
  }

  db.prepare(
    "UPDATE users SET totp_secret = NULL, totp_enabled = 0, updated_at = datetime('now') WHERE id = ?"
  ).run(user.id);

  logAudit({ id: user.id, email: user.email }, "disable_2fa", user.email);
  res.json({ success: true });
});

authRouter.post("/revoke-other-sessions", requireAuth, (req, res) => {
  getDb()
    .prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?")
    .run(req.authUser!.id, req.authUser!.sessionId);
  res.json({ success: true });
});

// ---------------------------------------------------------------------------
// Passkeys (WebAuthn passwordless authentication)
// ---------------------------------------------------------------------------

interface PendingChallenge {
  challenge: string;
  rpID: string;
  rpOrigin: string | string[];
  expiresAt: number;
}

const PASSKEY_CHALLENGE_TTL_MS = 5 * 60 * 1000;
const pendingRegChallenges = new Map<string, PendingChallenge>();
const pendingAuthChallenges = new Map<string, PendingChallenge>();

function pruneExpiredChallenges(map: Map<string, PendingChallenge>): void {
  const now = Date.now();
  for (const [k, v] of map.entries()) {
    if (now > v.expiresAt) map.delete(k);
  }
}

function getRpConfig(req: Request): {
  rpID: string;
  rpOrigin: string | string[];
  rpName: string;
} {
  const rawHost = (req.get("x-forwarded-host") || req.get("host") || "localhost")
    .split(",")[0]
    .trim();
  const hostNoPort = rawHost.split(":")[0];
  const proto = (req.get("x-forwarded-proto") || req.protocol || "https")
    .split(",")[0]
    .trim();

  const rpID = config.rpId || hostNoPort;
  const configuredOrigins = config.rpOrigin
    ? config.rpOrigin
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [];
  const rpOrigin =
    configuredOrigins.length > 1
      ? configuredOrigins
      : configuredOrigins[0] || `${proto}://${rawHost}`;

  return { rpID, rpOrigin, rpName: config.rpName };
}

function parseTransports(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((t) => typeof t === "string") : [];
  } catch {
    return [];
  }
}

authRouter.get("/passkeys", requireAuth, (req, res) => {
  const rows = getDb()
    .prepare(
      `SELECT id, name, device_type, backed_up, last_used_at, created_at
       FROM passkeys
       WHERE user_id = ?
       ORDER BY created_at DESC`
    )
    .all(req.authUser!.id) as Array<{
    id: string;
    name: string;
    device_type: string;
    backed_up: number;
    last_used_at: string | null;
    created_at: string;
  }>;

  res.json({
    passkeys: rows.map((r) => ({
      id: r.id,
      name: r.name,
      deviceType: r.device_type,
      backedUp: r.backed_up === 1,
      lastUsedAt: r.last_used_at,
      createdAt: r.created_at,
    })),
  });
});

authRouter.post("/passkeys/register/options", requireAuth, async (req, res) => {
  pruneExpiredChallenges(pendingRegChallenges);
  const { rpID, rpOrigin, rpName } = getRpConfig(req);
  const existing = getDb()
    .prepare("SELECT id, transports FROM passkeys WHERE user_id = ?")
    .all(req.authUser!.id) as Array<{ id: string; transports: string }>;

  const options = await generateRegistrationOptions({
    rpName,
    rpID,
    userID: new TextEncoder().encode(req.authUser!.id),
    userName: req.authUser!.email,
    userDisplayName: req.authUser!.name,
    attestationType: "none",
    excludeCredentials: existing.map((p) => ({
      id: p.id,
      transports: parseTransports(p.transports),
    })),
    authenticatorSelection: {
      residentKey: "required",
      userVerification: "required",
    },
  });

  pendingRegChallenges.set(req.authUser!.id, {
    challenge: options.challenge,
    rpID,
    rpOrigin,
    expiresAt: Date.now() + PASSKEY_CHALLENGE_TTL_MS,
  });

  res.json(options);
});

authRouter.post("/passkeys/register/verify", requireAuth, async (req, res) => {
  const pending = pendingRegChallenges.get(req.authUser!.id);
  pendingRegChallenges.delete(req.authUser!.id);

  if (!pending || Date.now() > pending.expiresAt) {
    res.status(400).json({ error: "Passkey registration challenge expired. Please try again." });
    return;
  }

  const response = req.body?.response as RegistrationResponseJSON | undefined;
  if (!response || typeof response !== "object") {
    res.status(400).json({ error: "Missing passkey registration response." });
    return;
  }

  const rawName = typeof req.body?.name === "string" ? req.body.name.trim() : "";
  const passkeyName = (rawName || "Passkey").slice(0, 80);

  try {
    const verification = await verifyRegistrationResponse({
      response,
      expectedChallenge: pending.challenge,
      expectedOrigin: pending.rpOrigin,
      expectedRPID: pending.rpID,
      requireUserVerification: true,
    });

    if (!verification.verified || !verification.registrationInfo) {
      res.status(400).json({ error: "Passkey verification failed." });
      return;
    }

    const { credential, credentialDeviceType, credentialBackedUp } =
      verification.registrationInfo;
    const publicKeyBase64Url = Buffer.from(credential.publicKey).toString("base64url");
    const transports = JSON.stringify(credential.transports || []);

    getDb()
      .prepare(
        `INSERT INTO passkeys (id, user_id, name, public_key, counter, device_type, backed_up, transports)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        credential.id,
        req.authUser!.id,
        passkeyName,
        publicKeyBase64Url,
        credential.counter,
        credentialDeviceType,
        credentialBackedUp ? 1 : 0,
        transports
      );

    logAudit(
      { id: req.authUser!.id, email: req.authUser!.email },
      "passkey_register",
      passkeyName
    );

    res.status(201).json({
      success: true,
      passkey: {
        id: credential.id,
        name: passkeyName,
        deviceType: credentialDeviceType,
        backedUp: credentialBackedUp,
      },
    });
  } catch (err) {
    res.status(400).json({ error: (err as Error).message || "Passkey registration failed." });
  }
});

authRouter.delete("/passkeys/:id", requireAuth, (req, res) => {
  const passkeyId = String(req.params.id || "");
  const db = getDb();
  const existing = db
    .prepare("SELECT id, name FROM passkeys WHERE id = ? AND user_id = ?")
    .get(passkeyId, req.authUser!.id) as { id: string; name: string } | undefined;

  if (!existing) {
    res.status(404).json({ error: "Passkey not found." });
    return;
  }

  db.prepare("DELETE FROM passkeys WHERE id = ? AND user_id = ?").run(
    existing.id,
    req.authUser!.id
  );
  logAudit(
    { id: req.authUser!.id, email: req.authUser!.email },
    "passkey_delete",
    existing.name
  );
  res.json({ success: true });
});

authRouter.post("/passkeys/login/options", rateLimit(30), async (req, res) => {
  pruneExpiredChallenges(pendingAuthChallenges);
  const { rpID, rpOrigin } = getRpConfig(req);
  const email =
    typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";

  let allowCredentials: Array<{ id: string; transports?: string[] }> | undefined;
  if (email) {
    const db = getDb();
    const user = db
      .prepare("SELECT id FROM users WHERE email = ? AND is_active = 1")
      .get(email) as { id: string } | undefined;
    if (user) {
      const creds = db
        .prepare("SELECT id, transports FROM passkeys WHERE user_id = ?")
        .all(user.id) as Array<{ id: string; transports: string }>;
      if (creds.length > 0) {
        allowCredentials = creds.map((c) => ({
          id: c.id,
          transports: parseTransports(c.transports),
        }));
      }
    }
  }

  const options = await generateAuthenticationOptions({
    rpID,
    userVerification: "required",
    allowCredentials,
  });

  const challengeId = crypto.randomUUID();
  pendingAuthChallenges.set(challengeId, {
    challenge: options.challenge,
    rpID,
    rpOrigin,
    expiresAt: Date.now() + PASSKEY_CHALLENGE_TTL_MS,
  });

  res.json({ challengeId, options });
});

authRouter.post("/passkeys/login/verify", rateLimit(30), async (req, res) => {
  const challengeId = typeof req.body?.challengeId === "string" ? req.body.challengeId : "";
  const response = req.body?.response as AuthenticationResponseJSON | undefined;
  const next = typeof req.body?.next === "string" ? req.body.next : undefined;

  const pending = pendingAuthChallenges.get(challengeId);
  pendingAuthChallenges.delete(challengeId);

  if (!pending || Date.now() > pending.expiresAt) {
    res.status(400).json({ error: "Passkey sign-in expired. Please try again." });
    return;
  }

  if (!response || typeof response !== "object" || typeof response.id !== "string") {
    res.status(400).json({ error: "Invalid passkey response." });
    return;
  }

  const db = getDb();
  const passkey = db
    .prepare("SELECT * FROM passkeys WHERE id = ?")
    .get(response.id) as PasskeyRow | undefined;

  if (!passkey) {
    res.status(401).json({ error: "Recognized passkey not found for this portal." });
    return;
  }

  const user = db
    .prepare("SELECT * FROM users WHERE id = ?")
    .get(passkey.user_id) as UserRow | undefined;

  if (!user) {
    res.status(401).json({ error: "User account not found." });
    return;
  }

  if (user.is_active !== 1) {
    res.status(403).json({ error: "This account has been disabled. Contact an administrator." });
    return;
  }

  try {
    const verification = await verifyAuthenticationResponse({
      response,
      expectedChallenge: pending.challenge,
      expectedOrigin: pending.rpOrigin,
      expectedRPID: pending.rpID,
      requireUserVerification: true,
      credential: {
        id: passkey.id,
        publicKey: new Uint8Array(Buffer.from(passkey.public_key, "base64url")),
        counter: passkey.counter,
        transports: parseTransports(passkey.transports),
      },
    });

    if (!verification.verified) {
      res.status(401).json({ error: "Passkey verification failed." });
      return;
    }

    db.prepare(
      `UPDATE passkeys
       SET counter = ?, backed_up = ?, last_used_at = datetime('now')
       WHERE id = ?`
    ).run(
      verification.authenticationInfo.newCounter,
      verification.authenticationInfo.credentialBackedUp ? 1 : 0,
      passkey.id
    );

    const token = createSession(user.id, req.ip, req.headers["user-agent"]);
    setSessionCookie(res, token);
    logAudit({ id: user.id, email: user.email }, "login_passkey", `${user.email} (${passkey.name})`);

    res.json({
      success: true,
      redirectTo: safeNextUrl(next),
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        isAdmin: user.is_admin === 1,
      },
    });
  } catch (err) {
    res.status(401).json({ error: (err as Error).message || "Passkey verification failed." });
  }
});
