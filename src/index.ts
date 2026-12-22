import path from "node:path";
import express from "express";
import { config } from "./config.js";
import { getDb, logAudit } from "./db.js";
import { clearSessionCookie, resolveSessionUser } from "./middleware.js";
import { authRouter } from "./routes/auth.js";
import { forwardAuthRouter } from "./routes/forwardAuth.js";
import { adminRouter } from "./routes/admin.js";

export function createApp() {
  getDb();
  const app = express();
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "1mb" }));

  // Health endpoint
  app.get("/api/health", (_req, res) => {
    try {
      getDb().prepare("SELECT 1").get();
      res.json({ status: "ok", service: "finance-portal", timestamp: new Date().toISOString() });
    } catch (err) {
      res.status(500).json({ status: "error", error: (err as Error).message });
    }
  });

  // Convenience GET /logout for apps behind SSO to redirect to on sign-out
  app.get("/logout", (req, res) => {
    const user = resolveSessionUser(req);
    if (user) {
      getDb().prepare("DELETE FROM sessions WHERE id = ?").run(user.sessionId);
      logAudit({ id: user.id, email: user.email }, "logout", user.email);
    }
    clearSessionCookie(res);
    res.redirect(302, "/login");
  });

  app.use("/api/auth", authRouter);
  app.use("/api", forwardAuthRouter);
  app.use("/api/admin", adminRouter);

  const publicDir = path.resolve(process.cwd(), "public");
  app.use(express.static(publicDir));

  // SPA fallback for portal routes (/, /login, /setup, /admin/*, /security)
  app.get("*", (_req, res) => {
    res.sendFile(path.join(publicDir, "index.html"));
  });

  return app;
}

const isMain =
  process.argv[1] &&
  (process.argv[1].endsWith("server.cjs") || process.argv[1].endsWith("index.ts"));

if (isMain) {
  const app = createApp();
  app.listen(config.port, "0.0.0.0", () => {
    console.log(`Finance Portal listening on http://0.0.0.0:${config.port}`);
  });
}
