import { describe, it, expect, beforeEach, afterEach } from "vitest";
import http from "node:http";
import type { AddressInfo } from "node:net";
import {
  hashPassword,
  verifyPassword,
  encryptSecret,
  decryptSecret,
  generateTotpSecret,
  generateTotpCode,
  verifyTotpCode,
} from "../src/crypto.js";
import { getDb, resetDbForTests } from "../src/db.js";
import { createApp } from "../src/index.js";

describe("crypto utilities", () => {
  it("hashes and verifies passwords with scrypt", () => {
    const hash = hashPassword("SuperSecretPassword123!");
    expect(verifyPassword("SuperSecretPassword123!", hash)).toBe(true);
    expect(verifyPassword("wrong-password", hash)).toBe(false);
  });

  it("encrypts and decrypts secrets with AES-256-GCM", () => {
    const plain = "JBSWY3DPEHPK3PXP";
    const enc = encryptSecret(plain);
    expect(enc).not.toContain(plain);
    expect(decryptSecret(enc)).toBe(plain);
  });

  it("generates and verifies RFC 6238 TOTP codes", () => {
    const secret = generateTotpSecret();
    const now = 1_700_000_000_000;
    const code = generateTotpCode(secret, now);
    expect(code).toMatch(/^\d{6}$/);
    expect(verifyTotpCode(secret, code, 1, now)).toBe(true);
    expect(verifyTotpCode(secret, code, 1, now + 25_000)).toBe(true);
    expect(verifyTotpCode(secret, "000000", 0, now)).toBe(code === "000000");
  });
});

describe("finance-portal HTTP & forward_auth", () => {
  let server: http.Server;
  let baseUrl: string;

  beforeEach(async () => {
    resetDbForTests();
    getDb(":memory:");
    const app = createApp();
    server = await new Promise<http.Server>((resolve) => {
      const s = app.listen(0, "127.0.0.1", () => resolve(s));
    });
    const { port } = server.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    resetDbForTests();
  });

  it("completes first-run setup, enforces forward_auth, and manages user roles", async () => {
    // 1. Unauthenticated forward_auth redirects HTML and 401s API
    const unauthHtml = await fetch(`${baseUrl}/api/forward-auth?app=brasil`, {
      redirect: "manual",
      headers: { Accept: "text/html", "X-Forwarded-Uri": "/brasil" },
    });
    expect(unauthHtml.status).toBe(302);
    expect(unauthHtml.headers.get("location")).toBe("/login?next=%2Fbrasil");

    const unauthApi = await fetch(`${baseUrl}/api/forward-auth?app=brasil`, {
      headers: { Accept: "application/json", "X-Forwarded-Uri": "/brasil/api/transactions" },
    });
    expect(unauthApi.status).toBe(401);

    // 2. First-run admin setup
    const setupRes = await fetch(`${baseUrl}/api/auth/setup`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Sven Admin",
        email: "sven@charltonshaw.co.uk",
        password: "VeryStrongPassword123!",
      }),
    });
    expect(setupRes.status).toBe(201);
    const adminCookie = setupRes.headers.get("set-cookie")!.split(";")[0];

    // 3. Admin forward_auth succeeds for /brasil with owner role
    const authOk = await fetch(`${baseUrl}/api/forward-auth?app=brasil`, {
      headers: { Cookie: adminCookie, Accept: "text/html", "X-Forwarded-Uri": "/brasil" },
    });
    expect(authOk.status).toBe(200);
    expect(authOk.headers.get("x-auth-user-email")).toBe("sven@charltonshaw.co.uk");
    expect(authOk.headers.get("x-auth-user-role")).toBe("owner");

    // 4. Admin creates an accountant with ONLY brasil access (no uk access)
    const createRes = await fetch(`${baseUrl}/api/admin/users`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: adminCookie },
      body: JSON.stringify({
        name: "Maria Contador",
        email: "maria@contador.br",
        password: "AccountantPassword123!",
        isAdmin: false,
        appRoles: { brasil: "accountant" },
      }),
    });
    expect(createRes.status).toBe(201);

    // 5. Accountant logs in
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "maria@contador.br",
        password: "AccountantPassword123!",
      }),
    });
    expect(loginRes.status).toBe(200);
    const acctCookie = loginRes.headers.get("set-cookie")!.split(";")[0];

    // 6. Accountant allowed on /brasil as accountant, blocked (403) on /uk
    const brasilOk = await fetch(`${baseUrl}/api/forward-auth?app=brasil`, {
      headers: { Cookie: acctCookie, Accept: "text/html", "X-Forwarded-Uri": "/brasil" },
    });
    expect(brasilOk.status).toBe(200);
    expect(brasilOk.headers.get("x-auth-user-role")).toBe("accountant");

    const ukDenied = await fetch(`${baseUrl}/api/forward-auth?app=uk`, {
      headers: { Cookie: acctCookie, Accept: "text/html", "X-Forwarded-Uri": "/uk/" },
    });
    expect(ukDenied.status).toBe(403);
  });
});
