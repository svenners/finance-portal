import crypto from "node:crypto";
import { Router } from "express";
import { z } from "zod";
import { getDb, logAudit, type AppRow, type UserRow } from "../db.js";
import { hashPassword } from "../crypto.js";
import { requireAdmin } from "../middleware.js";

export const adminRouter = Router();
adminRouter.use(requireAdmin);

const createUserSchema = z.object({
  email: z.string().email().max(255),
  name: z.string().trim().min(1).max(120),
  password: z.string().min(10, "Password must be at least 10 characters").max(200),
  isAdmin: z.boolean().default(false),
  appRoles: z.record(z.string(), z.string()).default({}),
});

const updateUserSchema = z.object({
  email: z.string().email().max(255).optional(),
  name: z.string().trim().min(1).max(120).optional(),
  isAdmin: z.boolean().optional(),
  isActive: z.boolean().optional(),
  appRoles: z.record(z.string(), z.string()).optional(),
});

const resetPasswordSchema = z.object({
  password: z.string().min(10, "Password must be at least 10 characters").max(200),
});

const createAppSchema = z.object({
  slug: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z0-9-]+$/, "Slug must contain only lowercase letters, digits, and hyphens"),
  name: z.string().trim().min(1).max(80),
  description: z.string().trim().max(240).default(""),
  urlPath: z
    .string()
    .trim()
    .refine(
      (v) => v.startsWith("/") || v.startsWith("https://"),
      "URL path must start with / or https://"
    ),
  icon: z.string().trim().max(20).default("app"),
  availableRoles: z.array(z.string().trim().min(1)).min(1),
});

function syncUserAppRoles(userId: string, appRoles: Record<string, string>): void {
  const db = getDb();
  const validApps = new Map<string, string[]>();
  const rows = db.prepare("SELECT slug, available_roles FROM apps").all() as Array<{
    slug: string;
    available_roles: string;
  }>;
  for (const r of rows) {
    validApps.set(r.slug, JSON.parse(r.available_roles) as string[]);
  }

  db.prepare("DELETE FROM user_app_roles WHERE user_id = ?").run(userId);
  const insert = db.prepare(
    "INSERT INTO user_app_roles (user_id, app_slug, role) VALUES (?, ?, ?)"
  );

  for (const [slug, role] of Object.entries(appRoles)) {
    if (!role || role === "none") continue;
    const allowed = validApps.get(slug);
    if (allowed && allowed.includes(role)) {
      insert.run(userId, slug, role);
    }
  }
}

adminRouter.get("/users", (_req, res) => {
  const db = getDb();
  const users = db
    .prepare("SELECT * FROM users ORDER BY created_at ASC")
    .all() as unknown as UserRow[];
  const roles = db
    .prepare("SELECT user_id, app_slug, role FROM user_app_roles")
    .all() as Array<{ user_id: string; app_slug: string; role: string }>;
  const sessionCounts = db
    .prepare(
      "SELECT user_id, COUNT(*) AS cnt FROM sessions WHERE expires_at > datetime('now') GROUP BY user_id"
    )
    .all() as Array<{ user_id: string; cnt: number }>;

  const rolesByUser = new Map<string, Record<string, string>>();
  for (const r of roles) {
    if (!rolesByUser.has(r.user_id)) rolesByUser.set(r.user_id, {});
    rolesByUser.get(r.user_id)![r.app_slug] = r.role;
  }

  const sessionsByUser = new Map<string, number>();
  for (const s of sessionCounts) {
    sessionsByUser.set(s.user_id, s.cnt);
  }

  const apps = (db.prepare("SELECT * FROM apps ORDER BY sort_order ASC, name ASC").all() as unknown as AppRow[]).map(
    (a) => ({
      slug: a.slug,
      name: a.name,
      description: a.description,
      urlPath: a.url_path,
      icon: a.icon,
      availableRoles: JSON.parse(a.available_roles) as string[],
    })
  );

  res.json({
    apps,
    users: users.map((u) => ({
      id: u.id,
      email: u.email,
      name: u.name,
      isAdmin: u.is_admin === 1,
      isActive: u.is_active === 1,
      totpEnabled: u.totp_enabled === 1,
      lastLoginAt: u.last_login_at,
      createdAt: u.created_at,
      activeSessions: sessionsByUser.get(u.id) || 0,
      appRoles: rolesByUser.get(u.id) || {},
    })),
  });
});

adminRouter.post("/users", (req, res) => {
  const parsed = createUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid input" });
    return;
  }

  const db = getDb();
  const cleanEmail = parsed.data.email.trim().toLowerCase();
  const existing = db.prepare("SELECT id FROM users WHERE email = ?").get(cleanEmail);
  if (existing) {
    res.status(409).json({ error: "A user with this email already exists." });
    return;
  }

  const userId = `u-${crypto.randomUUID()}`;
  const passwordHash = hashPassword(parsed.data.password);

  db.prepare(
    `INSERT INTO users (id, email, name, password_hash, is_admin, is_active)
     VALUES (?, ?, ?, ?, ?, 1)`
  ).run(userId, cleanEmail, parsed.data.name, passwordHash, parsed.data.isAdmin ? 1 : 0);

  syncUserAppRoles(userId, parsed.data.appRoles);
  logAudit(
    { id: req.authUser!.id, email: req.authUser!.email },
    "create_user",
    cleanEmail,
    { isAdmin: parsed.data.isAdmin, appRoles: parsed.data.appRoles }
  );

  res.status(201).json({ success: true, id: userId });
});

adminRouter.patch("/users/:id", (req, res) => {
  const parsed = updateUserSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid input" });
    return;
  }

  const db = getDb();
  const target = db.prepare("SELECT * FROM users WHERE id = ?").get(req.params.id) as
    | UserRow
    | undefined;
  if (!target) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  const nextIsAdmin = parsed.data.isAdmin ?? target.is_admin === 1;
  const nextIsActive = parsed.data.isActive ?? target.is_active === 1;

  // Guard: never remove/disable the last active super admin
  if (target.is_admin === 1 && target.is_active === 1 && (!nextIsAdmin || !nextIsActive)) {
    const activeAdminCount = (
      db
        .prepare("SELECT COUNT(*) AS c FROM users WHERE is_admin = 1 AND is_active = 1")
        .get() as { c: number }
    ).c;
    if (activeAdminCount <= 1) {
      res.status(400).json({ error: "Cannot demote or disable the last active administrator." });
      return;
    }
  }

  const nextEmail = parsed.data.email ? parsed.data.email.trim().toLowerCase() : target.email;
  const nextName = parsed.data.name ?? target.name;

  if (nextEmail !== target.email) {
    const conflict = db.prepare("SELECT id FROM users WHERE email = ?").get(nextEmail);
    if (conflict) {
      res.status(409).json({ error: "Another user already uses that email." });
      return;
    }
  }

  db.prepare(
    `UPDATE users
     SET email = ?, name = ?, is_admin = ?, is_active = ?, updated_at = datetime('now')
     WHERE id = ?`
  ).run(nextEmail, nextName, nextIsAdmin ? 1 : 0, nextIsActive ? 1 : 0, target.id);

  if (!nextIsActive) {
    db.prepare("DELETE FROM sessions WHERE user_id = ?").run(target.id);
  }

  if (parsed.data.appRoles !== undefined) {
    syncUserAppRoles(target.id, parsed.data.appRoles);
  }

  logAudit(
    { id: req.authUser!.id, email: req.authUser!.email },
    "update_user",
    nextEmail,
    { isAdmin: nextIsAdmin, isActive: nextIsActive, appRoles: parsed.data.appRoles }
  );

  res.json({ success: true });
});

adminRouter.post("/users/:id/reset-password", (req, res) => {
  const parsed = resetPasswordSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid password" });
    return;
  }

  const db = getDb();
  const target = db.prepare("SELECT * FROM users WHERE id = ?").get(req.params.id) as
    | UserRow
    | undefined;
  if (!target) {
    res.status(404).json({ error: "User not found." });
    return;
  }

  const newHash = hashPassword(parsed.data.password);
  db.prepare(
    "UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?"
  ).run(newHash, target.id);
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(target.id);

  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "reset_password", target.email);
  res.json({ success: true });
});

adminRouter.post("/users/:id/revoke-sessions", (req, res) => {
  const db = getDb();
  const target = db.prepare("SELECT email FROM users WHERE id = ?").get(req.params.id) as
    | { email: string }
    | undefined;
  if (!target) {
    res.status(404).json({ error: "User not found." });
    return;
  }
  db.prepare("DELETE FROM sessions WHERE user_id = ?").run(req.params.id);
  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "revoke_sessions", target.email);
  res.json({ success: true });
});

adminRouter.post("/users/:id/reset-2fa", (req, res) => {
  const db = getDb();
  const target = db.prepare("SELECT email FROM users WHERE id = ?").get(req.params.id) as
    | { email: string }
    | undefined;
  if (!target) {
    res.status(404).json({ error: "User not found." });
    return;
  }
  db.prepare(
    "UPDATE users SET totp_secret = NULL, totp_enabled = 0, updated_at = datetime('now') WHERE id = ?"
  ).run(req.params.id);
  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "reset_2fa", target.email);
  res.json({ success: true });
});

adminRouter.delete("/users/:id", (req, res) => {
  if (req.params.id === req.authUser!.id) {
    res.status(400).json({ error: "You cannot delete your own active admin account." });
    return;
  }
  const db = getDb();
  const target = db.prepare("SELECT email FROM users WHERE id = ?").get(req.params.id) as
    | { email: string }
    | undefined;
  if (!target) {
    res.status(404).json({ error: "User not found." });
    return;
  }
  db.prepare("DELETE FROM users WHERE id = ?").run(req.params.id);
  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "delete_user", target.email);
  res.json({ success: true });
});

adminRouter.get("/apps", (_req, res) => {
  const apps = getDb()
    .prepare("SELECT * FROM apps ORDER BY sort_order ASC, name ASC")
    .all() as unknown as AppRow[];
  res.json({
    apps: apps.map((a) => ({
      slug: a.slug,
      name: a.name,
      description: a.description,
      urlPath: a.url_path,
      icon: a.icon,
      availableRoles: JSON.parse(a.available_roles) as string[],
      sortOrder: a.sort_order,
    })),
  });
});

adminRouter.post("/apps", (req, res) => {
  const parsed = createAppSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: parsed.error.issues[0]?.message || "Invalid app config" });
    return;
  }

  const db = getDb();
  const existing = db.prepare("SELECT slug FROM apps WHERE slug = ?").get(parsed.data.slug);
  if (existing) {
    res.status(409).json({ error: `App '${parsed.data.slug}' already exists.` });
    return;
  }

  const maxOrder = (
    db.prepare("SELECT COALESCE(MAX(sort_order), 0) AS m FROM apps").get() as { m: number }
  ).m;

  db.prepare(
    `INSERT INTO apps (slug, name, description, url_path, icon, available_roles, sort_order)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    parsed.data.slug,
    parsed.data.name,
    parsed.data.description,
    parsed.data.urlPath,
    parsed.data.icon,
    JSON.stringify(parsed.data.availableRoles),
    maxOrder + 1
  );

  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "create_app", parsed.data.slug);
  res.status(201).json({ success: true });
});

adminRouter.delete("/apps/:slug", (req, res) => {
  const db = getDb();
  db.prepare("DELETE FROM apps WHERE slug = ?").run(req.params.slug);
  logAudit({ id: req.authUser!.id, email: req.authUser!.email }, "delete_app", req.params.slug);
  res.json({ success: true });
});

adminRouter.get("/audit", (_req, res) => {
  const logs = getDb()
    .prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100")
    .all();
  res.json({ logs });
});
