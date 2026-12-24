import path from "node:path";

function boolEnv(name: string, defaultVal: boolean): boolean {
  const v = process.env[name];
  if (v === undefined || v === "") return defaultVal;
  return v.toLowerCase() === "true" || v === "1";
}

export const config = {
  nodeEnv: process.env.NODE_ENV || "development",
  port: Number(process.env.PORT || 3002),
  databasePath:
    process.env.DATABASE_PATH ||
    path.resolve(process.cwd(), "data", "portal.db"),
  sessionSecret:
    process.env.SESSION_SECRET || "dev-insecure-secret-change-in-production",
  cookieName: process.env.COOKIE_NAME || "cs_portal_session",
  cookieDomain: (process.env.COOKIE_DOMAIN || "").trim(),
  cookieSecure: boolEnv(
    "COOKIE_SECURE",
    process.env.NODE_ENV === "production"
  ),
  portalUrl: (process.env.PORTAL_URL || "").trim().replace(/\/+$/, ""),
  sessionMaxAgeMs:
    Number(process.env.SESSION_MAX_AGE_DAYS || 30) * 24 * 60 * 60 * 1000,
  portalName: process.env.PORTAL_NAME || "Charlton Shaw Finance",
  totpIssuer: process.env.TOTP_ISSUER || "Charlton Shaw Finance",
  rpId: process.env.RP_ID || "",
  rpOrigin: process.env.RP_ORIGIN || "",
  rpName: process.env.RP_NAME || process.env.PORTAL_NAME || "Charlton Shaw Finance",
};
