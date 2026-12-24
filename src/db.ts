import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { config } from "./config.js";

export interface UserRow {
  id: string;
  email: string;
  name: string;
  password_hash: string;
  is_admin: number;
  is_active: number;
  totp_secret: string | null;
  totp_enabled: number;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AppRow {
  slug: string;
  name: string;
  description: string;
  url_path: string;
  icon: string;
  available_roles: string; // JSON array
  sort_order: number;
  created_at: string;
}

export interface UserAppRoleRow {
  user_id: string;
  app_slug: string;
  role: string;
}

export interface PasskeyRow {
  id: string;
  user_id: string;
  name: string;
  public_key: string;
  counter: number;
  device_type: string;
  backed_up: number;
  transports: string; // JSON array of strings
  last_used_at: string | null;
  created_at: string;
}

let dbInstance: DatabaseSync | null = null;

export function getDb(overridePath?: string): DatabaseSync {
  if (dbInstance) return dbInstance;
  const dbPath = overridePath || config.databasePath;
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");

  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      name TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      is_admin INTEGER NOT NULL DEFAULT 0,
      is_active INTEGER NOT NULL DEFAULT 1,
      totp_secret TEXT,
      totp_enabled INTEGER NOT NULL DEFAULT 0,
      last_login_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL UNIQUE,
      ip_address TEXT,
      user_agent TEXT,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

    CREATE TABLE IF NOT EXISTS apps (
      slug TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      description TEXT NOT NULL DEFAULT '',
      url_path TEXT NOT NULL,
      icon TEXT NOT NULL DEFAULT 'app',
      available_roles TEXT NOT NULL DEFAULT '["user"]',
      sort_order INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS user_app_roles (
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      app_slug TEXT NOT NULL REFERENCES apps(slug) ON DELETE CASCADE,
      role TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      updated_at TEXT NOT NULL DEFAULT (datetime('now')),
      PRIMARY KEY (user_id, app_slug)
    );
    CREATE INDEX IF NOT EXISTS idx_user_app_roles_app ON user_app_roles(app_slug);

    CREATE TABLE IF NOT EXISTS audit_logs (
      id TEXT PRIMARY KEY,
      actor_id TEXT,
      actor_email TEXT,
      action TEXT NOT NULL,
      target TEXT NOT NULL,
      details TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

    CREATE TABLE IF NOT EXISTS passkeys (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      name TEXT NOT NULL DEFAULT 'Passkey',
      public_key TEXT NOT NULL,
      counter INTEGER NOT NULL DEFAULT 0,
      device_type TEXT NOT NULL DEFAULT 'singleDevice',
      backed_up INTEGER NOT NULL DEFAULT 0,
      transports TEXT NOT NULL DEFAULT '[]',
      last_used_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );
    CREATE INDEX IF NOT EXISTS idx_passkeys_user ON passkeys(user_id);
  `);

  // Seed default Charlton Shaw apps if table is empty
  const appCount = (
    db.prepare("SELECT COUNT(*) AS c FROM apps").get() as { c: number }
  ).c;
  if (appCount === 0) {
    const insertApp = db.prepare(
      `INSERT INTO apps (slug, name, description, url_path, icon, available_roles, sort_order)
       VALUES (?, ?, ?, ?, ?, ?, ?)`
    );
    insertApp.run(
      "uk",
      "UK Ledger",
      "Charlton Shaw Ltd — UK financial ledger, VAT, and banking",
      "/uk/",
      "gb",
      JSON.stringify(["admin"]),
      1
    );
    insertApp.run(
      "brasil",
      "CS Agil Brasil",
      "Brazilian fiscal & financial ledger, NFS-e / NF-e, and PIX suite",
      "/brasil",
      "br",
      JSON.stringify(["owner", "editor", "accountant"]),
      2
    );
  }

  // Add show_in_portal column if missing (safe migration for existing databases)
  const appCols = db.prepare("PRAGMA table_info(apps)").all() as Array<{ name: string }>;
  if (!appCols.some((c) => c.name === "show_in_portal")) {
    db.exec("ALTER TABLE apps ADD COLUMN show_in_portal INTEGER NOT NULL DEFAULT 1;");
  }

  // Ensure CSHabitat app is registered for SSO (hidden from the Finance Portal homepage)
  const habitatExists = db
    .prepare("SELECT slug FROM apps WHERE slug = ?")
    .get("habitat");
  if (!habitatExists) {
    db.prepare(
      `INSERT INTO apps (slug, name, description, url_path, icon, available_roles, sort_order, show_in_portal)
       VALUES (?, ?, ?, ?, ?, ?, ?, 0)`
    ).run(
      "habitat",
      "CSHabitat",
      "Multi-property renovation & property management hub",
      "https://habitat.charltonshaw.co.uk",
      "hb",
      JSON.stringify(["admin"]),
      3
    );

    // Grant existing active super admins access to CSHabitat automatically
    const admins = db
      .prepare("SELECT id FROM users WHERE is_admin = 1 AND is_active = 1")
      .all() as Array<{ id: string }>;
    const grantRole = db.prepare(
      "INSERT OR IGNORE INTO user_app_roles (user_id, app_slug, role) VALUES (?, 'habitat', 'admin')"
    );
    for (const admin of admins) {
      grantRole.run(admin.id);
    }
  } else {
    db.prepare("UPDATE apps SET show_in_portal = 0 WHERE slug = 'habitat'").run();
  }

  dbInstance = db;
  return db;
}

export function resetDbForTests(): void {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

export function logAudit(
  actor: { id: string; email: string } | null,
  action: string,
  target: string,
  details?: Record<string, unknown>
): void {
  const db = getDb();
  db.prepare(
    `INSERT INTO audit_logs (id, actor_id, actor_email, action, target, details)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(
    `aud-${crypto.randomUUID()}`,
    actor?.id ?? null,
    actor?.email ?? null,
    action,
    target,
    details ? JSON.stringify(details) : null
  );
}
