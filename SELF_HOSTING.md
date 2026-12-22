# Self-Hosting Guide — Charlton Shaw Finance Portal & SSO

Unified authentication, optional TOTP 2FA, dynamic application launcher, and per-app user role management for **`https://finance.charltonshaw.co.uk`**.

## 1. Port Layout on VPS
| Service | Directory | Internal Bind | Public Path |
| :--- | :--- | :--- | :--- |
| **Finance Portal & SSO** | `~/finance-portal` | `127.0.0.1:3002` | `/` (`/login`, `/admin/*`, `/security`) |
| **UK Ledger** (`csltd_ledger`) | `~/uk-ledger-v2` | `127.0.0.1:3000` | `/uk/*` |
| **CS Agil Brasil** (`csagil`) | `~/csagil` | `127.0.0.1:3001` | `/brasil` & `/brasil/*` |

## 2. Initial Setup on VPS
```bash
git clone https://github.com/svenners/finance-portal.git ~/finance-portal
cd ~/finance-portal
cp .env.example .env
openssl rand -hex 32   # Paste into SESSION_SECRET in .env
nano .env
docker compose up -d --build --wait
```

## 3. Enable Trusted Proxy Auth in Downstream Apps
Add `TRUST_PROXY_AUTH=true` to both downstream `.env` files and recreate containers:
- `~/uk-ledger-v2/.env` → `TRUST_PROXY_AUTH=true`
- `~/csagil/.env` → `TRUST_PROXY_AUTH=true`

## 4. Unified Caddyfile (`/etc/caddy/Caddyfile`)
```caddy
finance.charltonshaw.co.uk {
    encode gzip

    # Strip any spoofed auth headers from external clients
    request_header -X-Auth-User-Id
    request_header -X-Auth-User-Email
    request_header -X-Auth-User-Name
    request_header -X-Auth-User-Role
    request_header -X-Auth-Is-Admin

    # UK Ledger (/uk)
    redir /uk /uk/
    handle_path /uk/* {
        forward_auth 127.0.0.1:3002 {
            uri /api/forward-auth?app=uk
            copy_headers X-Auth-User-Id X-Auth-User-Email X-Auth-User-Name X-Auth-User-Role X-Auth-Is-Admin
        }
        reverse_proxy 127.0.0.1:3000
    }

    # CS Agil Brasil (/brasil)
    @brasil path /brasil /brasil/*
    handle @brasil {
        forward_auth 127.0.0.1:3002 {
            uri /api/forward-auth?app=brasil
            copy_headers X-Auth-User-Id X-Auth-User-Email X-Auth-User-Name X-Auth-User-Role X-Auth-Is-Admin
        }
        reverse_proxy 127.0.0.1:3001
    }

    # Finance Portal & Unified Auth (/)
    handle {
        reverse_proxy 127.0.0.1:3002
    }
}
```

Validate and reload Caddy:
```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

## 5. First-Run Admin Account
Open **`https://finance.charltonshaw.co.uk`** in your browser.
On first run, you will be prompted to create the initial **Super Admin** account (use the same email you already use in UK Ledger / CS Agil so your existing workspaces link automatically). Once created, `/setup` locks permanently.
