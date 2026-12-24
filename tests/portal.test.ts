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

  it("supports passwordless passkey options, cryptographic login, and removal", async () => {
    const crypto = await import("node:crypto");

    // 1. Setup admin user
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
    const setupData = (await setupRes.json()) as { user: { id: string } };
    const adminCookie = setupRes.headers.get("set-cookie")!.split(";")[0];

    // 2. Unauthenticated passkey list is 401; authenticated returns empty list
    const unauthList = await fetch(`${baseUrl}/api/auth/passkeys`);
    expect(unauthList.status).toBe(401);

    const listRes = await fetch(`${baseUrl}/api/auth/passkeys`, {
      headers: { Cookie: adminCookie },
    });
    expect(listRes.status).toBe(200);
    expect(((await listRes.json()) as { passkeys: unknown[] }).passkeys).toEqual([]);

    // 3. Registration options require residentKey + userVerification for passwordless login
    const regOptsRes = await fetch(`${baseUrl}/api/auth/passkeys/register/options`, {
      method: "POST",
      headers: { Cookie: adminCookie },
    });
    expect(regOptsRes.status).toBe(200);
    const regOpts = (await regOptsRes.json()) as {
      challenge: string;
      authenticatorSelection?: { residentKey?: string; userVerification?: string };
    };
    expect(regOpts.challenge).toBeTruthy();
    expect(regOpts.authenticatorSelection?.residentKey).toBe("required");
    expect(regOpts.authenticatorSelection?.userVerification).toBe("required");

    // 4. Generate a real ECDSA P-256 keypair and store its COSE public key in the DB
    const { publicKey, privateKey } = crypto.generateKeyPairSync("ec", {
      namedCurve: "P-256",
    });
    const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
    const xBuf = Buffer.from(jwk.x, "base64url");
    const yBuf = Buffer.from(jwk.y, "base64url");
    // CBOR map { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y }
    const cosePublicKey = Buffer.concat([
      Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]),
      xBuf,
      Buffer.from([0x22, 0x58, 0x20]),
      yBuf,
    ]);
    const credId = Buffer.from("test-passkey-cred-1").toString("base64url");

    getDb()
      .prepare(
        `INSERT INTO passkeys (id, user_id, name, public_key, counter, device_type, backed_up, transports)
         VALUES (?, ?, ?, ?, 0, 'multiDevice', 1, '["internal"]')`
      )
      .run(credId, setupData.user.id, "MacBook Touch ID", cosePublicKey.toString("base64url"));

    // 5. Request passwordless login options (no email required)
    const loginOptsRes = await fetch(`${baseUrl}/api/auth/passkeys/login/options`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    expect(loginOptsRes.status).toBe(200);
    const { challengeId, options } = (await loginOptsRes.json()) as {
      challengeId: string;
      options: { challenge: string; rpId: string };
    };
    expect(challengeId).toBeTruthy();
    expect(options.challenge).toBeTruthy();

    // 6. Build and sign a valid WebAuthn assertion (UP=1 | UV=1 => flags 0x05, counter=1)
    const clientDataJSON = Buffer.from(
      JSON.stringify({
        type: "webauthn.get",
        challenge: options.challenge,
        origin: baseUrl,
        crossOrigin: false,
      })
    );
    const rpIdHash = crypto.createHash("sha256").update(options.rpId).digest();
    const flags = Buffer.from([0x05]); // UP + UV
    const signCount = Buffer.alloc(4);
    signCount.writeUInt32BE(1, 0);
    const authenticatorData = Buffer.concat([rpIdHash, flags, signCount]);
    const clientDataHash = crypto.createHash("sha256").update(clientDataJSON).digest();
    const signature = crypto.sign(
      "sha256",
      Buffer.concat([authenticatorData, clientDataHash]),
      privateKey
    );

    const verifyRes = await fetch(`${baseUrl}/api/auth/passkeys/login/verify`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challengeId,
        next: "/uk",
        response: {
          id: credId,
          rawId: credId,
          type: "public-key",
          clientExtensionResults: {},
          response: {
            clientDataJSON: clientDataJSON.toString("base64url"),
            authenticatorData: authenticatorData.toString("base64url"),
            signature: signature.toString("base64url"),
          },
        },
      }),
    });
    expect(verifyRes.status).toBe(200);
    const verifyData = (await verifyRes.json()) as {
      success: boolean;
      redirectTo: string;
      user: { email: string };
    };
    expect(verifyData.success).toBe(true);
    expect(verifyData.redirectTo).toBe("/uk");
    expect(verifyData.user.email).toBe("sven@charltonshaw.co.uk");

    const passkeyCookie = verifyRes.headers.get("set-cookie")!.split(";")[0];
    const fwdOk = await fetch(`${baseUrl}/api/forward-auth?app=uk`, {
      headers: { Cookie: passkeyCookie, Accept: "text/html", "X-Forwarded-Uri": "/uk" },
    });
    expect(fwdOk.status).toBe(200);

    // 7. Delete passkey
    const delRes = await fetch(`${baseUrl}/api/auth/passkeys/${encodeURIComponent(credId)}`, {
      method: "DELETE",
      headers: { Cookie: passkeyCookie },
    });
    expect(delRes.status).toBe(200);

    const listAfter = await fetch(`${baseUrl}/api/auth/passkeys`, {
      headers: { Cookie: passkeyCookie },
    });
    expect(((await listAfter.json()) as { passkeys: unknown[] }).passkeys).toEqual([]);
  });

  it("supports cross-subdomain SSO for habitat.charltonshaw.co.uk", async () => {
    const { config } = await import("../src/config.js");
    const { safeNextUrl } = await import("../src/middleware.js");
    const prevDomain = config.cookieDomain;
    const prevPortalUrl = config.portalUrl;

    config.cookieDomain = ".charltonshaw.co.uk";
    config.portalUrl = "https://finance.charltonshaw.co.uk";

    try {
      // safeNextUrl allows trusted sibling subdomains and blocks external hosts
      expect(safeNextUrl("https://habitat.charltonshaw.co.uk/dashboard")).toBe(
        "https://habitat.charltonshaw.co.uk/dashboard"
      );
      expect(safeNextUrl("https://evil.example.com/phish")).toBe("/");

      // Unauthenticated request from habitat.charltonshaw.co.uk redirects to finance portal login
      const unauthHabitat = await fetch(`${baseUrl}/api/forward-auth?app=habitat`, {
        redirect: "manual",
        headers: {
          Accept: "text/html",
          "X-Forwarded-Host": "habitat.charltonshaw.co.uk",
          "X-Forwarded-Uri": "/",
        },
      });
      expect(unauthHabitat.status).toBe(302);
      expect(unauthHabitat.headers.get("location")).toBe(
        "https://finance.charltonshaw.co.uk/login?next=https%3A%2F%2Fhabitat.charltonshaw.co.uk%2F"
      );

      // Setup admin user and verify Domain=.charltonshaw.co.uk is set on Set-Cookie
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
      const rawSetCookie = setupRes.headers.get("set-cookie") || "";
      expect(rawSetCookie.toLowerCase()).toContain("domain=.charltonshaw.co.uk");

      const adminCookie = rawSetCookie.split(";")[0];

      // Authenticated admin passes forward_auth for habitat with admin role
      const habitatOk = await fetch(`${baseUrl}/api/forward-auth?app=habitat`, {
        headers: {
          Cookie: adminCookie,
          Accept: "text/html",
          "X-Forwarded-Host": "habitat.charltonshaw.co.uk",
          "X-Forwarded-Uri": "/",
        },
      });
      expect(habitatOk.status).toBe(200);
      expect(habitatOk.headers.get("x-auth-user-email")).toBe("sven@charltonshaw.co.uk");
      expect(habitatOk.headers.get("x-auth-user-role")).toBe("admin");

      // CSHabitat is hidden from the Finance Portal homepage launcher
      const meRes = await fetch(`${baseUrl}/api/auth/me`, {
        headers: { Cookie: adminCookie },
      });
      const meData = (await meRes.json()) as { apps: Array<{ slug: string }> };
      expect(meData.apps.some((a) => a.slug === "habitat")).toBe(false);
      expect(meData.apps.some((a) => a.slug === "uk")).toBe(true);
    } finally {
      config.cookieDomain = prevDomain;
      config.portalUrl = prevPortalUrl;
    }
  });
});
