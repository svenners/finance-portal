const state = {
  loading: true,
  portalName: "Charlton Shaw Finance",
  needsSetup: false,
  authenticated: false,
  user: null,
  apps: [],
  view: "portal", // portal | security | admin-users | admin-apps | admin-audit
  passkeys: [],
  adminUsers: [],
  adminApps: [],
  auditLogs: [],
  flash: null,
  modal: null,
  loginRequiresTotp: false,
  totpSetup: null,
};

function supportsPasskeys() {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    typeof navigator.credentials !== "undefined"
  );
}

function base64urlToUint8Array(base64url) {
  const pad = "=".repeat((4 - (base64url.length % 4)) % 4);
  const base64 = (base64url + pad).replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(base64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function bufferToBase64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function defaultPasskeyName() {
  const ua = navigator.userAgent || "";
  if (/iPhone/i.test(ua)) return "iPhone";
  if (/iPad/i.test(ua)) return "iPad";
  if (/Macintosh|Mac OS X/i.test(ua)) return "Mac";
  if (/Windows/i.test(ua)) return "Windows PC";
  if (/Android/i.test(ua)) return "Android Device";
  if (/Linux/i.test(ua)) return "Linux Device";
  return "Passkey";
}

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function setFlash(type, text) {
  state.flash = { type, text };
  render();
}

function getNextParam() {
  const params = new URLSearchParams(window.location.search);
  const next = (params.get("next") || "/").trim();
  if (next.startsWith("/") && !next.startsWith("//")) return next;
  if (next.startsWith("https://")) return next;
  return "/";
}

function syncViewFromPath() {
  const p = window.location.pathname;
  if (p.startsWith("/admin/users")) state.view = "admin-users";
  else if (p.startsWith("/admin/apps")) state.view = "admin-apps";
  else if (p.startsWith("/admin/audit")) state.view = "admin-audit";
  else if (p.startsWith("/security")) state.view = "security";
  else state.view = "portal";
}

function navigate(path, view) {
  window.history.pushState({}, "", path);
  state.view = view;
  state.flash = null;
  state.modal = null;
  if (view === "security") loadPasskeys();
  else if (view === "admin-users") loadAdminUsers();
  else if (view === "admin-apps") loadAdminApps();
  else if (view === "admin-audit") loadAuditLogs();
  else render();
}

async function bootstrap() {
  try {
    const data = await api("/api/auth/me");
    state.portalName = data.portalName || "Charlton Shaw Finance";
    state.needsSetup = data.needsSetup;
    state.authenticated = data.authenticated;
    state.user = data.user;
    state.apps = data.apps || [];
    syncViewFromPath();
    if (state.authenticated) {
      if (state.view === "security") await loadPasskeys();
      else if (state.user?.isAdmin) {
        if (state.view === "admin-users") await loadAdminUsers();
        else if (state.view === "admin-apps") await loadAdminApps();
        else if (state.view === "admin-audit") await loadAuditLogs();
      }
    }
  } catch (err) {
    state.flash = { type: "error", text: err.message };
  } finally {
    state.loading = false;
    render();
  }
}

async function loadPasskeys() {
  try {
    const data = await api("/api/auth/passkeys");
    state.passkeys = data.passkeys || [];
  } catch (err) {
    state.flash = { type: "error", text: err.message };
  }
  render();
}

async function loadAdminUsers() {
  const data = await api("/api/admin/users");
  state.adminUsers = data.users || [];
  state.adminApps = data.apps || [];
  render();
}

async function loadAdminApps() {
  const data = await api("/api/admin/apps");
  state.adminApps = data.apps || [];
  render();
}

async function loadAuditLogs() {
  const data = await api("/api/admin/audit");
  state.auditLogs = data.logs || [];
  render();
}

function iconLabel(icon) {
  if (icon === "gb") return "UK";
  if (icon === "br") return "BR";
  return icon ? icon.slice(0, 2).toUpperCase() : "AP";
}

function renderFlash() {
  if (!state.flash) return "";
  const cls = state.flash.type === "error" ? "alert-error" : "alert-success";
  return `<div class="alert ${cls}">${esc(state.flash.text)}</div>`;
}

function renderSetupView() {
  return `
    <div class="auth-wrap">
      <div class="auth-card">
        <div class="auth-header">
          <div class="brand-badge">CS</div>
          <h1>Initial Admin Setup</h1>
          <p>Create the first administrator account for ${esc(state.portalName)}.</p>
        </div>
        ${renderFlash()}
        <form id="setup-form">
          <div class="field">
            <label>Full Name</label>
            <input name="name" required placeholder="e.g. Sven Charlton" />
          </div>
          <div class="field">
            <label>Email Address</label>
            <input name="email" type="email" required placeholder="you@charltonshaw.co.uk" />
          </div>
          <div class="field">
            <label>Password (min 10 characters)</label>
            <input name="password" type="password" required minlength="10" placeholder="••••••••••" />
          </div>
          <button class="btn btn-primary btn-block" type="submit">Create Super Admin & Enter</button>
        </form>
      </div>
    </div>
  `;
}

function renderLoginView() {
  return `
    <div class="auth-wrap">
      <div class="auth-card">
        <div class="auth-header">
          <div class="brand-badge">CS</div>
          <h1>${esc(state.portalName)}</h1>
          <p>Sign in once to access all your financial applications.</p>
        </div>
        ${renderFlash()}
        <form id="login-form">
          <div class="field">
            <label>Email Address</label>
            <input name="email" type="email" required autocomplete="username webauthn" value="${esc(state.lastEmail || "")}" placeholder="user@charltonshaw.co.uk" />
          </div>
          <div class="field">
            <label>Password</label>
            <input name="password" type="password" required autocomplete="current-password" value="${esc(state.lastPassword || "")}" placeholder="••••••••••" />
          </div>
          ${
            state.loginRequiresTotp
              ? `<div class="field">
                   <label>Authenticator App Code (6 digits)</label>
                   <input name="totpCode" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required autofocus placeholder="123456" />
                 </div>`
              : ""
          }
          <button class="btn btn-primary btn-block" type="submit">
            ${state.loginRequiresTotp ? "Verify Code & Sign In" : "Sign In"}
          </button>
        </form>
        ${
          supportsPasskeys()
            ? `
              <div class="auth-divider"><span>or</span></div>
              <button class="btn btn-secondary btn-block" type="button" id="passkey-login-btn">
                Sign in with Passkey
              </button>
            `
            : ""
        }
      </div>
    </div>
  `;
}

function renderTopbar() {
  return `
    <header class="topbar">
      <div class="topbar-inner">
        <a class="brand" href="/" data-nav="portal">
          <span class="brand-badge">CS</span>
          <span>${esc(state.portalName)}</span>
        </a>
        <nav class="nav">
          <button class="${state.view === "portal" ? "active" : ""}" data-nav="portal">Applications</button>
          <button class="${state.view === "security" ? "active" : ""}" data-nav="security">Security & 2FA</button>
          ${
            state.user?.isAdmin
              ? `
                <button class="${state.view === "admin-users" ? "active" : ""}" data-nav="admin-users">Users</button>
                <button class="${state.view === "admin-apps" ? "active" : ""}" data-nav="admin-apps">Apps</button>
                <button class="${state.view === "admin-audit" ? "active" : ""}" data-nav="admin-audit">Audit Log</button>
              `
              : ""
          }
        </nav>
        <div class="user-pill">
          <span><strong>${esc(state.user.name)}</strong> (${esc(state.user.email)})</span>
          <button class="btn btn-secondary btn-sm" id="logout-btn">Sign Out</button>
        </div>
      </div>
    </header>
  `;
}

function renderPortalView() {
  const cards =
    state.apps.length > 0
      ? state.apps
          .map(
            (a) => `
            <a class="app-card" href="${esc(a.url_path)}">
              <div>
                <div class="app-card-top">
                  <div class="app-icon">${esc(iconLabel(a.icon))}</div>
                  <span class="badge">${esc(a.role)}</span>
                </div>
                <h2>${esc(a.name)}</h2>
                <p>${esc(a.description || a.url_path)}</p>
              </div>
              <div class="app-card-foot">
                <span>Open ${esc(a.name)}</span>
                <span>&rarr;</span>
              </div>
            </a>`
          )
          .join("")
      : `<div class="card"><p>No applications are assigned to your account yet. Please contact an administrator.</p></div>`;

  return `
    <div class="page-head">
      <div>
        <h1>Applications</h1>
        <p>Welcome back, ${esc(state.user.name)}. Choose an application to open.</p>
      </div>
      ${
        state.user.isAdmin
          ? `<button class="btn btn-primary" data-nav="admin-users">Manage Users & Access</button>`
          : ""
      }
    </div>
    ${renderFlash()}
    <div class="grid-apps">${cards}</div>
  `;
}

function renderSecurityView() {
  const totpCard = state.user.totpEnabled
    ? `
      <div class="row-between" style="margin-bottom:0.75rem">
        <div>
          <strong>Two-Factor Authentication (TOTP)</strong>
          <div style="font-size:0.84rem;color:var(--muted)">Protected with an authenticator app.</div>
        </div>
        <span class="badge">Enabled</span>
      </div>
      <form id="disable-2fa-form" style="max-width:380px">
        <div class="field">
          <label>Confirm Password to Disable 2FA</label>
          <input name="password" type="password" required placeholder="Current password" />
        </div>
        <button class="btn btn-danger btn-sm" type="submit">Disable 2FA</button>
      </form>
    `
    : state.totpSetup
      ? `
        <strong>Set Up Authenticator App</strong>
        <p style="font-size:0.85rem;color:var(--muted)">Scan this QR code with Google Authenticator, 1Password, or Apple Passwords, then enter the 6-digit code below.</p>
        <div class="qr-box">
          <img src="${esc(state.totpSetup.qrDataUrl)}" alt="2FA QR Code" width="200" height="200" />
          <div class="mono">Manual key: ${esc(state.totpSetup.secret)}</div>
        </div>
        <form id="enable-2fa-form" style="max-width:320px">
          <div class="field">
            <label>6-Digit Verification Code</label>
            <input name="code" inputmode="numeric" pattern="[0-9]{6}" maxlength="6" required placeholder="123456" />
          </div>
          <div class="actions">
            <button class="btn btn-primary" type="submit">Confirm & Enable 2FA</button>
            <button class="btn btn-secondary" type="button" id="cancel-2fa-btn">Cancel</button>
          </div>
        </form>
      `
      : `
        <div class="row-between">
          <div>
            <strong>Two-Factor Authentication (TOTP)</strong>
            <div style="font-size:0.84rem;color:var(--muted)">Add a 6-digit authenticator code to protect all apps on this domain.</div>
          </div>
          <button class="btn btn-primary btn-sm" id="start-2fa-btn">Enable 2FA</button>
        </div>
      `;

  const passkeyRows =
    state.passkeys.length > 0
      ? `
        <div class="table-wrap" style="margin-top:1rem">
          <table>
            <thead>
              <tr>
                <th>Passkey</th>
                <th>Type</th>
                <th>Last Used</th>
                <th>Added</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              ${state.passkeys
                .map(
                  (pk) => `
                  <tr>
                    <td><strong>${esc(pk.name)}</strong></td>
                    <td>
                      <span class="badge ${pk.backedUp ? "" : "badge-muted"}">
                        ${pk.backedUp ? "Synced" : "Device-bound"}
                      </span>
                    </td>
                    <td>${esc(pk.lastUsedAt || "Never")}</td>
                    <td>${esc(pk.createdAt)}</td>
                    <td style="text-align:right">
                      <button class="btn btn-danger btn-sm" data-delete-passkey="${esc(pk.id)}" data-passkey-name="${esc(pk.name)}">Remove</button>
                    </td>
                  </tr>
                `
                )
                .join("")}
            </tbody>
          </table>
        </div>
      `
      : `<p style="font-size:0.84rem;color:var(--muted);margin:0.85rem 0 0">No passkeys registered yet.</p>`;

  const passkeysCard = `
    <div class="card">
      <div class="row-between" style="flex-wrap:wrap;gap:0.75rem">
        <div>
          <strong>Passkeys (Passwordless Sign-In)</strong>
          <div style="font-size:0.84rem;color:var(--muted)">
            Sign in with Touch ID, Face ID, Windows Hello, or a security key without entering a password or 2FA code.
          </div>
        </div>
      </div>
      ${
        supportsPasskeys()
          ? `
            <form id="register-passkey-form" class="passkey-form">
              <input name="name" maxlength="80" placeholder="Device name (e.g. ${esc(defaultPasskeyName())})" value="${esc(defaultPasskeyName())}" />
              <button class="btn btn-primary btn-sm" type="submit" id="register-passkey-btn">Add Passkey</button>
            </form>
          `
          : `<p style="font-size:0.84rem;color:var(--warn);margin:0.75rem 0 0">Passkeys require a supported browser over HTTPS.</p>`
      }
      ${passkeyRows}
    </div>
  `;

  return `
    <div class="page-head">
      <div>
        <h1>Account Security</h1>
        <p>Manage your passkeys, password, 2FA, and active sessions across all applications.</p>
      </div>
    </div>
    ${renderFlash()}
    ${passkeysCard}
    <div class="card">${totpCard}</div>
    <div class="card">
      <h3 style="margin-top:0">Change Password</h3>
      <form id="change-password-form" style="max-width:420px">
        <div class="field">
          <label>Current Password</label>
          <input name="currentPassword" type="password" required />
        </div>
        <div class="field">
          <label>New Password (min 10 characters)</label>
          <input name="newPassword" type="password" required minlength="10" />
        </div>
        <button class="btn btn-primary" type="submit">Update Password</button>
      </form>
    </div>
    <div class="card">
      <div class="row-between">
        <div>
          <strong>Other Active Sessions</strong>
          <div style="font-size:0.84rem;color:var(--muted)">Sign out of all other browsers and devices immediately.</div>
        </div>
        <button class="btn btn-secondary btn-sm" id="revoke-other-btn">Sign Out Other Devices</button>
      </div>
    </div>
  `;
}

function renderAdminUsersView() {
  const rows = state.adminUsers
    .map((u) => {
      const roleBadges = state.adminApps
        .map((a) => {
          const r = u.appRoles[a.slug];
          return r
            ? `<span class="badge">${esc(a.slug)}: ${esc(r)}</span>`
            : `<span class="badge badge-muted">${esc(a.slug)}: none</span>`;
        })
        .join(" ");

      return `
        <tr>
          <td>
            <strong>${esc(u.name)}</strong>
            ${u.isAdmin ? '<span class="badge" style="margin-left:6px">Super Admin</span>' : ""}
            <div style="font-size:0.78rem;color:var(--muted)">${esc(u.email)}</div>
          </td>
          <td>
            ${u.isActive ? '<span class="badge">Active</span>' : '<span class="badge badge-danger">Disabled</span>'}
            ${u.totpEnabled ? ' <span class="badge badge-warn">2FA</span>' : ""}
          </td>
          <td><div class="actions">${roleBadges}</div></td>
          <td>
            <div>${u.activeSessions} session(s)</div>
            <div style="font-size:0.75rem;color:var(--muted)">${u.lastLoginAt ? esc(u.lastLoginAt) : "Never"}</div>
          </td>
          <td>
            <div class="actions">
              <button class="btn btn-secondary btn-sm" data-edit-user="${esc(u.id)}">Edit</button>
              <button class="btn btn-secondary btn-sm" data-reset-pw="${esc(u.id)}">Reset PW</button>
              <button class="btn btn-secondary btn-sm" data-revoke="${esc(u.id)}">Logout</button>
              ${u.totpEnabled ? `<button class="btn btn-secondary btn-sm" data-reset-2fa="${esc(u.id)}">Reset 2FA</button>` : ""}
              ${u.id !== state.user.id ? `<button class="btn btn-danger btn-sm" data-delete-user="${esc(u.id)}">Delete</button>` : ""}
            </div>
          </td>
        </tr>
      `;
    })
    .join("");

  return `
    <div class="page-head">
      <div>
        <h1>User Management</h1>
        <p>Control user accounts, passwords, and per-application roles across finance.charltonshaw.co.uk.</p>
      </div>
      <button class="btn btn-primary" id="new-user-btn">+ Add User</button>
    </div>
    ${renderFlash()}
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>User</th>
              <th>Status</th>
              <th>Application Access</th>
              <th>Activity</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderAdminAppsView() {
  const rows = state.adminApps
    .map(
      (a) => `
        <tr>
          <td><strong>${esc(a.name)}</strong><div class="mono" style="color:var(--muted)">${esc(a.slug)}</div></td>
          <td class="mono">${esc(a.urlPath)}</td>
          <td>${a.availableRoles.map((r) => `<span class="badge">${esc(r)}</span>`).join(" ")}</td>
          <td>
            <button class="btn btn-danger btn-sm" data-delete-app="${esc(a.slug)}">Remove</button>
          </td>
        </tr>`
    )
    .join("");

  return `
    <div class="page-head">
      <div>
        <h1>Registered Applications</h1>
        <p>Apps listed here appear in the User Management role matrix and Portal dashboard.</p>
      </div>
      <button class="btn btn-primary" id="new-app-btn">+ Register App</button>
    </div>
    ${renderFlash()}
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Application</th><th>URL Path</th><th>Roles</th><th>Actions</th></tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderAuditView() {
  const rows = state.auditLogs
    .map(
      (l) => `
        <tr>
          <td class="mono">${esc(l.created_at)}</td>
          <td>${esc(l.actor_email || "system")}</td>
          <td><span class="badge">${esc(l.action)}</span></td>
          <td>${esc(l.target)}</td>
          <td class="mono" style="color:var(--muted)">${esc(l.details || "")}</td>
        </tr>`
    )
    .join("");

  return `
    <div class="page-head">
      <div>
        <h1>Audit Log</h1>
        <p>Recent authentication and user administration events.</p>
      </div>
    </div>
    <div class="card">
      <div class="table-wrap">
        <table>
          <thead>
            <tr><th>Time (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr>
          </thead>
          <tbody>${rows || '<tr><td colspan="5">No audit entries yet.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderModal() {
  if (!state.modal) return "";
  if (state.modal.type === "user") {
    const u = state.modal.user;
    const isEdit = Boolean(u);
    const appSelects = state.adminApps
      .map((a) => {
        const current = u ? u.appRoles[a.slug] || "none" : "none";
        const opts = ["none", ...a.availableRoles]
          .map(
            (r) =>
              `<option value="${esc(r)}" ${current === r ? "selected" : ""}>${
                r === "none" ? "No access" : esc(r)
              }</option>`
          )
          .join("");
        return `
          <div class="field">
            <label>${esc(a.name)} (${esc(a.urlPath)})</label>
            <select name="role_${esc(a.slug)}">${opts}</select>
          </div>`;
      })
      .join("");

    return `
      <div class="modal-backdrop" id="modal-backdrop">
        <div class="modal">
          <h2>${isEdit ? "Edit User" : "Create New User"}</h2>
          <form id="user-modal-form">
            <div class="field">
              <label>Full Name</label>
              <input name="name" required value="${esc(u?.name || "")}" />
            </div>
            <div class="field">
              <label>Email Address</label>
              <input name="email" type="email" required value="${esc(u?.email || "")}" />
            </div>
            ${
              !isEdit
                ? `<div class="field">
                     <label>Initial Password (min 10 characters)</label>
                     <input name="password" type="password" required minlength="10" />
                   </div>`
                : ""
            }
            <label class="checkbox-row">
              <input type="checkbox" name="isAdmin" ${u?.isAdmin ? "checked" : ""} />
              Super Admin (can manage users & apps in this portal)
            </label>
            ${
              isEdit
                ? `<label class="checkbox-row">
                     <input type="checkbox" name="isActive" ${u.isActive ? "checked" : ""} />
                     Account Active
                   </label>`
                : ""
            }
            <hr style="border:none;border-top:1px solid var(--border);margin:1rem 0" />
            <strong style="display:block;margin-bottom:0.65rem;font-size:0.88rem">Application Roles</strong>
            ${appSelects}
            <div class="actions" style="justify-content:flex-end;margin-top:1.25rem">
              <button class="btn btn-secondary" type="button" id="close-modal-btn">Cancel</button>
              <button class="btn btn-primary" type="submit">${isEdit ? "Save Changes" : "Create User"}</button>
            </div>
          </form>
        </div>
      </div>
    `;
  }

  if (state.modal.type === "reset-password") {
    return `
      <div class="modal-backdrop" id="modal-backdrop">
        <div class="modal">
          <h2>Reset Password for ${esc(state.modal.user.email)}</h2>
          <p style="font-size:0.84rem;color:var(--muted)">Setting a new password will immediately sign this user out of all active sessions.</p>
          <form id="reset-pw-form">
            <div class="field">
              <label>New Password (min 10 characters)</label>
              <input name="password" type="password" required minlength="10" autofocus />
            </div>
            <div class="actions" style="justify-content:flex-end">
              <button class="btn btn-secondary" type="button" id="close-modal-btn">Cancel</button>
              <button class="btn btn-primary" type="submit">Reset Password</button>
            </div>
          </form>
        </div>
      </div>
    `;
  }

  if (state.modal.type === "app") {
    return `
      <div class="modal-backdrop" id="modal-backdrop">
        <div class="modal">
          <h2>Register Application</h2>
          <form id="app-modal-form">
            <div class="field">
              <label>Slug (lowercase, e.g. spain)</label>
              <input name="slug" required pattern="[a-z0-9-]+" placeholder="spain" />
            </div>
            <div class="field">
              <label>Display Name</label>
              <input name="name" required placeholder="Spain Ledger" />
            </div>
            <div class="field">
              <label>URL Path</label>
              <input name="urlPath" required placeholder="/spain" />
            </div>
            <div class="field">
              <label>Description</label>
              <input name="description" placeholder="Short description for the portal card" />
            </div>
            <div class="field">
              <label>Roles (comma-separated)</label>
              <input name="roles" required value="admin, editor, viewer" />
            </div>
            <div class="actions" style="justify-content:flex-end">
              <button class="btn btn-secondary" type="button" id="close-modal-btn">Cancel</button>
              <button class="btn btn-primary" type="submit">Register App</button>
            </div>
          </form>
        </div>
      </div>
    `;
  }
  return "";
}

function render() {
  const root = document.getElementById("app");
  if (state.loading) {
    root.innerHTML = `<div class="auth-wrap"><p style="color:rgba(255,255,255,0.85)">Loading...</p></div>`;
    return;
  }
  if (state.needsSetup) {
    root.innerHTML = renderSetupView();
    bindEvents();
    return;
  }
  if (!state.authenticated) {
    root.innerHTML = renderLoginView();
    bindEvents();
    return;
  }

  let body = "";
  if (state.view === "security") body = renderSecurityView();
  else if (state.view === "admin-users" && state.user.isAdmin) body = renderAdminUsersView();
  else if (state.view === "admin-apps" && state.user.isAdmin) body = renderAdminAppsView();
  else if (state.view === "admin-audit" && state.user.isAdmin) body = renderAuditView();
  else body = renderPortalView();

  root.innerHTML = `${renderTopbar()}<main class="container">${body}</main>${renderModal()}`;
  bindEvents();
}

function bindEvents() {
  document.querySelectorAll("[data-nav]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      const target = el.getAttribute("data-nav");
      const map = {
        portal: "/",
        security: "/security",
        "admin-users": "/admin/users",
        "admin-apps": "/admin/apps",
        "admin-audit": "/admin/audit",
      };
      navigate(map[target] || "/", target);
    });
  });

  const setupForm = document.getElementById("setup-form");
  if (setupForm) {
    setupForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(setupForm);
      try {
        await api("/api/auth/setup", {
          method: "POST",
          body: JSON.stringify({
            name: fd.get("name"),
            email: fd.get("email"),
            password: fd.get("password"),
          }),
        });
        window.location.href = "/";
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const loginForm = document.getElementById("login-form");
  if (loginForm) {
    loginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(loginForm);
      state.lastEmail = String(fd.get("email") || "");
      state.lastPassword = String(fd.get("password") || "");
      try {
        const res = await api("/api/auth/login", {
          method: "POST",
          body: JSON.stringify({
            email: state.lastEmail,
            password: state.lastPassword,
            totpCode: fd.get("totpCode") || undefined,
            next: getNextParam(),
          }),
        });
        if (res.requiresTotp) {
          state.loginRequiresTotp = true;
          state.flash = null;
          render();
          return;
        }
        window.location.href = res.redirectTo || "/";
      } catch (err) {
        if (err.data?.requiresTotp) state.loginRequiresTotp = true;
        setFlash("error", err.message);
      }
    });
  }

  const passkeyLoginBtn = document.getElementById("passkey-login-btn");
  if (passkeyLoginBtn) {
    passkeyLoginBtn.addEventListener("click", async () => {
      passkeyLoginBtn.disabled = true;
      passkeyLoginBtn.textContent = "Waiting for passkey...";
      try {
        const emailInput = document.querySelector('#login-form input[name="email"]');
        const email = emailInput ? emailInput.value.trim() : "";
        const { challengeId, options } = await api("/api/auth/passkeys/login/options", {
          method: "POST",
          body: JSON.stringify(email ? { email } : {}),
        });

        const publicKey = {
          ...options,
          challenge: base64urlToUint8Array(options.challenge),
          allowCredentials: (options.allowCredentials || []).map((c) => ({
            ...c,
            id: base64urlToUint8Array(c.id),
          })),
        };

        const cred = await navigator.credentials.get({ publicKey });
        if (!cred) throw new Error("Passkey sign-in was cancelled.");

        const assertion = {
          id: cred.id,
          rawId: bufferToBase64url(cred.rawId),
          type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment || undefined,
          clientExtensionResults: cred.getClientExtensionResults
            ? cred.getClientExtensionResults()
            : {},
          response: {
            clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
            authenticatorData: bufferToBase64url(cred.response.authenticatorData),
            signature: bufferToBase64url(cred.response.signature),
            userHandle: cred.response.userHandle
              ? bufferToBase64url(cred.response.userHandle)
              : undefined,
          },
        };

        const res = await api("/api/auth/passkeys/login/verify", {
          method: "POST",
          body: JSON.stringify({
            challengeId,
            response: assertion,
            next: getNextParam(),
          }),
        });
        window.location.href = res.redirectTo || "/";
      } catch (err) {
        const msg =
          err?.name === "NotAllowedError"
            ? "Passkey sign-in was cancelled or timed out."
            : err?.message || "Passkey sign-in failed.";
        setFlash("error", msg);
      }
    });
  }

  const registerPasskeyForm = document.getElementById("register-passkey-form");
  if (registerPasskeyForm) {
    registerPasskeyForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("register-passkey-btn");
      const fd = new FormData(registerPasskeyForm);
      const name = String(fd.get("name") || "").trim() || defaultPasskeyName();
      if (btn) {
        btn.disabled = true;
        btn.textContent = "Waiting for device...";
      }
      try {
        const options = await api("/api/auth/passkeys/register/options", {
          method: "POST",
        });

        const publicKey = {
          ...options,
          challenge: base64urlToUint8Array(options.challenge),
          user: {
            ...options.user,
            id: base64urlToUint8Array(options.user.id),
          },
          excludeCredentials: (options.excludeCredentials || []).map((c) => ({
            ...c,
            id: base64urlToUint8Array(c.id),
          })),
        };

        const cred = await navigator.credentials.create({ publicKey });
        if (!cred) throw new Error("Passkey registration was cancelled.");

        const attestation = {
          id: cred.id,
          rawId: bufferToBase64url(cred.rawId),
          type: cred.type,
          authenticatorAttachment: cred.authenticatorAttachment || undefined,
          clientExtensionResults: cred.getClientExtensionResults
            ? cred.getClientExtensionResults()
            : {},
          response: {
            clientDataJSON: bufferToBase64url(cred.response.clientDataJSON),
            attestationObject: bufferToBase64url(cred.response.attestationObject),
            transports: cred.response.getTransports ? cred.response.getTransports() : undefined,
            publicKeyAlgorithm: cred.response.getPublicKeyAlgorithm
              ? cred.response.getPublicKeyAlgorithm()
              : undefined,
          },
        };

        await api("/api/auth/passkeys/register/verify", {
          method: "POST",
          body: JSON.stringify({ name, response: attestation }),
        });

        await loadPasskeys();
        setFlash("success", `Passkey "${name}" registered for passwordless sign-in.`);
      } catch (err) {
        const msg =
          err?.name === "NotAllowedError"
            ? "Passkey registration was cancelled or timed out."
            : err?.name === "InvalidStateError"
              ? "This device already has a passkey registered for your account."
              : err?.message || "Passkey registration failed.";
        setFlash("error", msg);
      }
    });
  }

  document.querySelectorAll("[data-delete-passkey]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete-passkey");
      const name = btn.getAttribute("data-passkey-name") || "this passkey";
      if (!confirm(`Remove passkey "${name}"?`)) return;
      try {
        await api(`/api/auth/passkeys/${encodeURIComponent(id)}`, { method: "DELETE" });
        await loadPasskeys();
        setFlash("success", `Removed passkey "${name}".`);
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  });

  const logoutBtn = document.getElementById("logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" }).catch(() => {});
      window.location.href = "/login";
    });
  }

  const changePwForm = document.getElementById("change-password-form");
  if (changePwForm) {
    changePwForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(changePwForm);
      try {
        await api("/api/auth/change-password", {
          method: "POST",
          body: JSON.stringify({
            currentPassword: fd.get("currentPassword"),
            newPassword: fd.get("newPassword"),
          }),
        });
        changePwForm.reset();
        setFlash("success", "Password updated and other sessions signed out.");
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const start2fa = document.getElementById("start-2fa-btn");
  if (start2fa) {
    start2fa.addEventListener("click", async () => {
      try {
        state.totpSetup = await api("/api/auth/2fa/setup", { method: "POST" });
        state.flash = null;
        render();
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const cancel2fa = document.getElementById("cancel-2fa-btn");
  if (cancel2fa) {
    cancel2fa.addEventListener("click", () => {
      state.totpSetup = null;
      render();
    });
  }

  const enable2fa = document.getElementById("enable-2fa-form");
  if (enable2fa) {
    enable2fa.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(enable2fa);
      try {
        await api("/api/auth/2fa/enable", {
          method: "POST",
          body: JSON.stringify({ code: fd.get("code") }),
        });
        state.totpSetup = null;
        state.user.totpEnabled = true;
        setFlash("success", "Two-factor authentication is now enabled.");
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const disable2fa = document.getElementById("disable-2fa-form");
  if (disable2fa) {
    disable2fa.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(disable2fa);
      try {
        await api("/api/auth/2fa/disable", {
          method: "POST",
          body: JSON.stringify({ password: fd.get("password") }),
        });
        state.user.totpEnabled = false;
        setFlash("success", "Two-factor authentication has been disabled.");
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const revokeOther = document.getElementById("revoke-other-btn");
  if (revokeOther) {
    revokeOther.addEventListener("click", async () => {
      await api("/api/auth/revoke-other-sessions", { method: "POST" });
      setFlash("success", "Signed out of all other devices.");
    });
  }

  const newUserBtn = document.getElementById("new-user-btn");
  if (newUserBtn) {
    newUserBtn.addEventListener("click", () => {
      state.modal = { type: "user", user: null };
      render();
    });
  }

  document.querySelectorAll("[data-edit-user]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const u = state.adminUsers.find((x) => x.id === btn.getAttribute("data-edit-user"));
      state.modal = { type: "user", user: u };
      render();
    });
  });

  document.querySelectorAll("[data-reset-pw]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const u = state.adminUsers.find((x) => x.id === btn.getAttribute("data-reset-pw"));
      state.modal = { type: "reset-password", user: u };
      render();
    });
  });

  document.querySelectorAll("[data-revoke]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-revoke");
      await api(`/api/admin/users/${encodeURIComponent(id)}/revoke-sessions`, { method: "POST" });
      setFlash("success", "User sessions revoked.");
      await loadAdminUsers();
    });
  });

  document.querySelectorAll("[data-reset-2fa]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-reset-2fa");
      if (!confirm("Reset 2FA for this user?")) return;
      await api(`/api/admin/users/${encodeURIComponent(id)}/reset-2fa`, { method: "POST" });
      setFlash("success", "2FA reset for user.");
      await loadAdminUsers();
    });
  });

  document.querySelectorAll("[data-delete-user]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.getAttribute("data-delete-user");
      if (!confirm("Permanently delete this user and revoke all access?")) return;
      try {
        await api(`/api/admin/users/${encodeURIComponent(id)}`, { method: "DELETE" });
        setFlash("success", "User deleted.");
        await loadAdminUsers();
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  });

  const newAppBtn = document.getElementById("new-app-btn");
  if (newAppBtn) {
    newAppBtn.addEventListener("click", () => {
      state.modal = { type: "app" };
      render();
    });
  }

  document.querySelectorAll("[data-delete-app]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const slug = btn.getAttribute("data-delete-app");
      if (!confirm(`Remove application '${slug}' from the portal?`)) return;
      await api(`/api/admin/apps/${encodeURIComponent(slug)}`, { method: "DELETE" });
      setFlash("success", `Removed '${slug}'.`);
      await loadAdminApps();
    });
  });

  const closeModal = document.getElementById("close-modal-btn");
  if (closeModal) {
    closeModal.addEventListener("click", () => {
      state.modal = null;
      render();
    });
  }

  const userModalForm = document.getElementById("user-modal-form");
  if (userModalForm) {
    userModalForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(userModalForm);
      const appRoles = {};
      for (const a of state.adminApps) {
        const val = String(fd.get(`role_${a.slug}`) || "none");
        if (val !== "none") appRoles[a.slug] = val;
      }
      const u = state.modal.user;
      try {
        if (u) {
          await api(`/api/admin/users/${encodeURIComponent(u.id)}`, {
            method: "PATCH",
            body: JSON.stringify({
              name: fd.get("name"),
              email: fd.get("email"),
              isAdmin: fd.get("isAdmin") === "on",
              isActive: fd.get("isActive") === "on",
              appRoles,
            }),
          });
          state.modal = null;
          setFlash("success", "User updated.");
        } else {
          await api("/api/admin/users", {
            method: "POST",
            body: JSON.stringify({
              name: fd.get("name"),
              email: fd.get("email"),
              password: fd.get("password"),
              isAdmin: fd.get("isAdmin") === "on",
              appRoles,
            }),
          });
          state.modal = null;
          setFlash("success", "User created.");
        }
        await loadAdminUsers();
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const resetPwForm = document.getElementById("reset-pw-form");
  if (resetPwForm) {
    resetPwForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(resetPwForm);
      try {
        await api(`/api/admin/users/${encodeURIComponent(state.modal.user.id)}/reset-password`, {
          method: "POST",
          body: JSON.stringify({ password: fd.get("password") }),
        });
        state.modal = null;
        setFlash("success", "Password reset and user sessions revoked.");
        await loadAdminUsers();
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }

  const appModalForm = document.getElementById("app-modal-form");
  if (appModalForm) {
    appModalForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const fd = new FormData(appModalForm);
      const roles = String(fd.get("roles") || "")
        .split(",")
        .map((r) => r.trim())
        .filter(Boolean);
      try {
        await api("/api/admin/apps", {
          method: "POST",
          body: JSON.stringify({
            slug: fd.get("slug"),
            name: fd.get("name"),
            urlPath: fd.get("urlPath"),
            description: fd.get("description") || "",
            availableRoles: roles,
          }),
        });
        state.modal = null;
        setFlash("success", "Application registered.");
        await loadAdminApps();
      } catch (err) {
        setFlash("error", err.message);
      }
    });
  }
}

window.addEventListener("popstate", () => {
  syncViewFromPath();
  render();
});

bootstrap();
