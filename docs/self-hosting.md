# Self-Hosting Aperture Gateway & Fleet Setup

This guide covers standing up a self-hosted **Aperture Gateway** (`aperture-gateway`) with your own edge reverse proxy, identity provider, and fleet machines—using zero hardcoded organization or vendor assumptions.

It combines:

- **Split-horizon LAN TLS + DNS** for low-latency local access (`gateway.example.com` -> your LAN reverse proxy)
- **BYO Cloudflare Tunnel + Zero Trust Access** for zero-inbound-port remote access (with **Service Tokens** for headless machine connectors and SSO for browsers)
- **BYO Authelia OIDC (Authorization Code + PKCE `S256`)** for native browser SSO on `/ui` (eliminating manual Bearer token prompts on LAN and WAN)
- **Multi-namespace Switchframe host connectors** (`gateway-connectors.d/<namespace>.json`) so one workstation can participate in multiple independent fleets simultaneously
- **Knowledge-repo pairing** (`config/aperture/loadout.json`, `config/aperture/fleet.json`, and `venueSources`) to populate the Aperture Workbench

---

## 1. Architecture Overview

```text
  LAN Browser / Machine Connector              Remote Browser / Roaming Machine
               │                                               │
   Split-horizon DNS (A/AAAA)                   Public DNS -> Cloudflare Edge
     -> LAN Reverse Proxy                         -> Zero Trust Access (SSO / Service Token)
        (NGINX / Caddy, TLS)                        -> cloudflared Connector(s) (1..N HA)
               │  X-Forwarded-Proto: https                     │  X-Forwarded-Proto: https
               └──────────────────────┬────────────────────────┘
                                      ▼
                       Aperture Gateway Hub (:8765)
                  ┌────────────────────────────────────┐
                  │  /healthz   -> {"ok":true} minimal │
                  │  /gw        -> multi auth (JWT +   │
                  │                Authelia JWKS)      │
                  │  /ui & /api -> browserAuth         │
                  │                (edgeJwt + oidc)    │
                  │  /data      -> gateway-state.json  │
                  └────────────────────────────────────┘
```

### Design choices for reliability & defense-in-depth

1. **Minimal `/healthz` (`healthzMode: "minimal"`):** Unauthenticated liveness probes return strictly `{"ok":true}` with `Cache-Control: no-store`, avoiding any metadata, version, or fleet topology disclosure on public edges.
2. **Composite `multi` machine auth:** Pair a locally verified Ed25519/RS256 JWT public key with an Authelia/OIDC JWKS verifier (`jwksStaleGraceMs: 86400000`) so machine connectors stay online even if your IdP restarts.
3. **Explicit `trustedProxyIps` (never blanket `trustProxy: true`):** Gateway only honors `X-Forwarded-Proto: https` and edge identity headers from explicitly listed proxy IPs or IPv4 CIDRs. Every TLS reverse proxy **and every active `cloudflared` tunnel connector** must be listed.
4. **Zero-secret repository hygiene:** Keep signing keys, OIDC session secrets, and Zero Trust Service Token headers strictly outside Git (mounted mode `0600` files or Vault-backed commands).

---

## 2. Generate Local Machine-Auth & Browser-Session Keys

Store generated secrets inside the host directory you will bind-mount into the container at `/data` (for example `/srv/aperture-gateway/data/keys`, mode `0700` dir / `0600` files) so backups preserve state without committing credentials to Git. Keep `fleet-jwt.key.pem` strictly on the signing/operator host—never mount the private signing key inside the Gateway container.

```bash
# Create host directories owned by the non-root user running rootless Podman
sudo install -d -o "$USER" -g "$(id -gn)" -m 0700 \
  /srv/aperture-gateway/signing \
  /srv/aperture-gateway/data/keys \
  /srv/aperture-gateway/data/state/backups \
  /var/lib/aperture/my-fleet

# 1. Ed25519 keypair for local machine-connector JWTs
#    Keep fleet-jwt.key.pem off the Gateway container (e.g. in an operator key directory)
#    and place only the public key under /srv/aperture-gateway/data/keys/.
openssl genpkey -algorithm ED25519 -out /srv/aperture-gateway/signing/fleet-jwt.key.pem
chmod 600 /srv/aperture-gateway/signing/fleet-jwt.key.pem
openssl pkey -in /srv/aperture-gateway/signing/fleet-jwt.key.pem -pubout \
  -out /srv/aperture-gateway/data/keys/fleet-jwt.pub.pem

# 2. 32-byte random HMAC key for OIDC browser session cookies
#    (rotating this file automatically invalidates active browser sessions & SSE/AHP sockets)
openssl rand -hex 32 > /srv/aperture-gateway/data/keys/oidc-session.secret
chmod 600 /srv/aperture-gateway/data/keys/oidc-session.secret
```

### Mint machine-connector JWTs (`EdDSA`)

Gateway's `jwt` verifier authenticates connectors independently of Cloudflare Access Service Tokens. Mint a short-lived or scheduled-rotation EdDSA JWT per principal/machine using Node.js (`crypto.sign`) and distribute **only the signed token** (or run a local `auth.command` mint helper backed by your Vault):

```bash
node -e '
const fs = require("node:fs"), crypto = require("node:crypto");
const b64u = x => Buffer.from(typeof x === "string" ? x : JSON.stringify(x)).toString("base64url");
const now = Math.floor(Date.now() / 1000);
const hdr = b64u({ alg: "EdDSA", typ: "JWT" });
const pay = b64u({
  iss: "https://gateway.example.com",
  aud: "aperture-gw:my-fleet",
  sub: "operator",
  roles: ["provider", "user", "admin"],
  iat: now,
  exp: now + 30 * 86400, // rotate before expiry via auth.command or cron
});
const key = crypto.createPrivateKey(fs.readFileSync("/srv/aperture-gateway/signing/fleet-jwt.key.pem"));
const sig = crypto.sign(null, Buffer.from(`${hdr}.${pay}`), key).toString("base64url");
console.log(`${hdr}.${pay}.${sig}`);
' > /var/lib/aperture/my-fleet/gateway-token.jwt
chmod 600 /var/lib/aperture/my-fleet/gateway-token.jwt
```

For ongoing renewal without distributing long-lived files, configure `auth: { "scheme": "jwt", "command": "<mint-helper>", "args": [...] }` in the connector drop-in so Gateway Connector fetches a fresh short-lived token on every reconnect.

---

## 3. Configure Aperture Gateway Hub (`gateway-hub.json`)

Create `/srv/aperture-gateway/data/gateway-hub.json` on the host (mounted into the container as `/data/gateway-hub.json`; all paths **inside** the JSON refer to container-side `/data/...` paths):

```json
{
  "schemaVersion": 1,
  "host": "0.0.0.0",
  "port": 8765,
  "path": "/gw",
  "healthzMode": "minimal",
  "auth": {
    "scheme": "multi",
    "verifiers": [
      {
        "scheme": "jwt",
        "publicKeyPath": "/data/keys/fleet-jwt.pub.pem",
        "issuer": "https://gateway.example.com",
        "audience": "aperture-gw:my-fleet"
      },
      {
        "scheme": "authelia",
        "issuer": "https://auth.example.com",
        "audience": "aperture-gw:my-fleet",
        "requiredGroup": "admins",
        "jwksStaleGraceMs": 86400000
      }
    ]
  },
  "browserAuth": {
    "publicOrigin": "https://gateway.example.com",
    "trustedProxyIps": [
      "127.0.0.1",
      "::1",
      "198.51.100.10",
      "198.51.100.11",
      "172.30.32.0/23"
    ],
    "edgeJwt": {
      "issuer": "https://my-team.cloudflareaccess.com",
      "audience": "<cloudflare-access-application-aud-tag>",
      "jwksUri": "https://my-team.cloudflareaccess.com/cdn-cgi/access/certs",
      "headerName": "cf-access-jwt-assertion",
      "cookieName": "CF_Authorization",
      "subjectClaim": "email",
      "allowedPrincipals": ["operator@example.com"],
      "roles": ["user", "admin"]
    },
    "oidc": {
      "issuer": "https://auth.example.com",
      "clientId": "aperture-gateway",
      "redirectUri": "https://gateway.example.com/auth/callback",
      "scopes": "openid profile email groups",
      "requiredGroup": "admins",
      "sessionSecretFile": "/data/keys/oidc-session.secret",
      "sessionTtlSec": 28800,
      "roles": ["user", "admin"]
    }
  },
  "state": {
    "path": "/data/state/gateway-state.json",
    "backupDir": "/data/state/backups",
    "machineId": "gateway-hub-primary",
    "autoMigrate": true
  }
}
```

> **Note on `browserAuth` modes:** You can enable **only** `oidc` (LAN/direct IdP), **only** `edgeJwt` (Cloudflare Access everywhere), or **both** together. When both are configured, requests arriving through Cloudflare Access with a verified `Cf-Access-Jwt-Assertion` authenticate immediately without a second sign-in, while LAN requests without an edge JWT seamlessly redirect through `/auth/login` to your OIDC provider.

### Run the Gateway OCI container

Build from `modules/gateway/Containerfile` and run rootless with `--read-only`, `--userns=keep-id`, and `--user "$(id -u):$(id -g)"` so the container runs with the invoking user's UID/GID and can read the host-owned `0700`/`0600` files under `/srv/aperture-gateway/data` and write `/data/state`:

```bash
podman build -f modules/gateway/Containerfile -t aperture-gateway:local .

podman run -d --name aperture-gateway \
  --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --userns=keep-id --user "$(id -u):$(id -g)" \
  -p 127.0.0.1:8765:8765 \
  -v /srv/aperture-gateway/data:/data:Z \
  aperture-gateway:local \
  serve --config /data/gateway-hub.json
```

If you host Gateway inside an appliance platform (such as a Home Assistant Add-on or Kubernetes pod), bind `/data` to the platform's backed-up storage and wire its health watchdog to `http://127.0.0.1:8765/healthz`.

### Back up and restore Gateway state

`aperture gateway state backup` returns a JSON `backupPath` and, when Forum is configured, a `forumBackupPath` ending in `.forum.sqlite`. Run it on the active Gateway writer, not a standby. Keep both files together with their original names. The SQLite snapshot includes committed Forum updates, including answers and pending resume requests. You do not need the live database's WAL files.

Restore offline to unused state paths. The destination must not contain SQLite sidecar files (`-wal`, `-shm`, or `-journal`).

```bash
aperture gateway state restore <backup.json> --state-file <new-state.json>
```

If using a non-default Forum database path, pass `--forum-store-path <new-forum.sqlite>` to restore and to offline backups. Set the same path in `forumStorePath` in the Hub config or pass `--forum-store <new-forum.sqlite>` to `gateway serve`. Configure the Hub to use the restored state paths before starting it. This command restores Gateway state and Forum records; it does not copy the separate Tier 2 object store.

Use a real directory and file for the Forum database. Gateway rejects symbolic links at the database and its SQLite sidecar paths.
Forum snapshots are staged in an owner-only directory before publication. On Windows this requires a filesystem with access-control lists and Windows PowerShell.

During Gateway handover, the standby defers opening Forum SQLite until it owns the writer lease. If the Forum database is unavailable after startup, Forum-bound workers stay fenced, but ordinary sessions remain available for repair.

An empty database does not restore a Forum worker's authority. If Gateway state marks a Session as Forum-bound but the binding is missing, restore the matching Forum snapshot or use a fresh Session. Admitting the old Session to a new Thread does not repair the binding.

---

## 4. BYO Authelia OIDC Provider (`auth.example.com`)

Configure a public Authorization Code + PKCE (`S256`) client in Authelia's `configuration.yml`. If you use `{{ secret "..." }}` file expressions below, enable Authelia's `template` configuration filter (for example `X_AUTHELIA_CONFIG_FILTERS=template` or `--config.experimental.filters template`)—or pass secrets via Authelia's `*_FILE` environment variables:

```yaml
identity_providers:
  oidc:
    # Provision mode-0600 secrets outside Git (e.g. /var/lib/authelia/oidc-{hmac.secret,jwks.key.pem})
    hmac_secret: '{{ secret "/var/lib/authelia/oidc-hmac.secret" }}'
    jwks:
      - key_id: 'aperture-oidc-rsa'
        algorithm: 'RS256'
        use: 'sig'
        key: '{{ secret "/var/lib/authelia/oidc-jwks.key.pem" }}'
    cors:
      endpoints:
        - 'authorization'
        - 'token'
        - 'revocation'
        - 'introspection'
        - 'userinfo'
      allowed_origins_from_client_redirect_uris: true
    # Authelia omits `groups` from ID tokens by default in authorization_code flow;
    # Gateway verifies `requiredGroup` against ID-token claims, so include `groups` explicitly.
    claims_policies:
      aperture_gateway:
        id_token:
          - 'groups'
          - 'email'
          - 'preferred_username'
          - 'name'
    clients:
      - client_id: 'aperture-gateway'
        client_name: 'Aperture Gateway Workbench'
        public: true
        authorization_policy: 'two_factor' # or 'one_factor' for LAN-only setups
        claims_policy: 'aperture_gateway'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://gateway.example.com/auth/callback'
        scopes:
          - 'openid'
          - 'profile'
          - 'email'
          - 'groups'
        response_types:
          - 'code'
        grant_types:
          - 'authorization_code'
        token_endpoint_auth_method: 'none'
        consent_mode: 'implicit'
```

Verify discovery before testing Gateway login:

```bash
curl -fsS https://auth.example.com/.well-known/openid-configuration | jq '{issuer, authorization_endpoint, token_endpoint, jwks_uri}'
```

---

## 5. BYO Cloudflare Tunnel & Zero Trust Access

Using Cloudflare Tunnel removes any need to forward inbound ports on your router while keeping unauthenticated traffic off your Gateway.

### 5.1 Tunnel ingress route

Add a public hostname ingress rule in your Cloudflare Tunnel configuration pointing `gateway.example.com` to your Gateway listener:
- For a **co-located** `cloudflared` connector on the Gateway host (or same container network), route to `http://127.0.0.1:8765` (or `http://aperture-gateway:8765`).
- For **off-host active-active `cloudflared` replicas** on a second LAN host, route to a LAN-reachable TLS endpoint (such as your Gateway host's LAN NGINX reverse proxy `https://198.51.100.10:443` with `originServerName: gateway.example.com`) so traffic stays encrypted across the LAN and reaches the same Gateway Hub.

Add **every** TLS reverse proxy and **every** active `cloudflared` connector's source IP (or container subnet CIDR) to `browserAuth.trustedProxyIps` in `gateway-hub.json`.

> **Troubleshooting tip (DNS-over-HTTPS / `400 https-required`):** Browsers such as Firefox often default to DNS-over-HTTPS (DoH), bypassing your LAN split-horizon DNS and routing through Cloudflare's public edge even while on your LAN. Cloudflare load-balances requests across all healthy tunnel connectors. If any replica connector's IP is missing from `trustedProxyIps`, requests landing on that replica drop `X-Forwarded-Proto: https` and return `400 HTTPS is required for browser authentication` even though the address bar displays `https://`.

### 5.2 Zero Trust Access application & policies

Create a **Self-Hosted Access Application** for `gateway.example.com` in Cloudflare Zero Trust:

1. **Human SSO policy (Action: `Allow`):** Allow your operator identity provider (GitHub, Google, Entra ID, or OIDC) matching `operator@example.com`. Copy the application's **Audience (AUD) Tag** into `browserAuth.edgeJwt.audience`.
2. **Machine Connector policy (Action: `Service Auth`):** Create a **Service Token** (`CF-Access-Client-Id` / `CF-Access-Client-Secret`) and add a `Service Auth` policy allowing that token so non-interactive `gateway connect` WebSockets (`wss://gateway.example.com/gw`) pass Zero Trust cleanly without interactive login.
3. **Optional `/healthz` bypass:** If an external uptime monitor probes `/healthz`, you may keep `/healthz` protected or allow it—with `healthzMode: "minimal"`, `/healthz` exposes strictly `{"ok":true}`.

Verify that unauthenticated external probes are blocked at the edge (expect `302` to Cloudflare Access):

```bash
curl -sS -o /dev/null -w '%{http_code} %{redirect_url}\n' https://gateway.example.com/ui
```

---

## 6. Split-Horizon LAN DNS & Reverse Proxy TLS

For direct LAN access without hair-pinning through Cloudflare:

1. **Local DNS override:** Add a local `A` (and `AAAA` if applicable) record on your LAN DNS server resolving `gateway.example.com` to your LAN reverse proxy (for example `198.51.100.10`).
2. **TLS certificate:** Issue a valid Let's Encrypt certificate covering `gateway.example.com` (using DNS-01 challenge so no inbound HTTP-01 port is needed).
3. **Reverse proxy config (NGINX example):** Proxy both HTTPS UI/API traffic and long-lived `/gw` + `/api/v1/hosts/*/ahp` WebSockets, setting an unambiguous single-value `X-Forwarded-Proto https` header:

```nginx
server {
    listen 443 ssl http2;
    server_name gateway.example.com;

    ssl_certificate     /etc/ssl/certs/gateway.example.com.fullchain.pem;
    ssl_certificate_key /etc/ssl/private/gateway.example.com.key.pem;

    location / {
        proxy_pass http://127.0.0.1:8765;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;

        # WebSocket upgrade support for /gw and /api/v1/hosts/:id/ahp,
        # plus unbuffered streaming for SSE (/api/v1/events)
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

Make sure the reverse proxy's source IP (as seen by Aperture Gateway) is included in `browserAuth.trustedProxyIps`.

---

## 7. Connect Machines & Multi-Namespace Coexistence

Every host enrolled with Switchframe + `aperture-harness` runs the background `gateway-connector` service. To support one or more independent fleets on the same machine without pipe or SSH collisions, place a drop-in JSON file per namespace in:

- **Linux / macOS:** `~/.local/share/aperture-harness/state/gateway-connector/gateway-connectors.d/<namespace>.json`
- **Windows:** `%LOCALAPPDATA%\aperture-harness\state\gateway-connector\gateway-connectors.d\<namespace>.json`

### 7.1 Zero Trust Service Token headers (on-demand)

Store your Cloudflare Access Service Token headers in a mode-`0600` file (never in Git), or supply a Vault-backed `command` that prints JSON headers to stdout on each reconnect:

```json
{
  "CF-Access-Client-Id": "<service-token-client-id>.access",
  "CF-Access-Client-Secret": "<service-token-client-secret>"
}
```

### 7.2 Drop-in connector config (`gateway-connectors.d/my-fleet.json`)

Use **absolute paths** in JSON fields (`tokenFile`, `wsHeaders.headersFile`); connector configs resolve paths with `path.resolve()` and do **not** shell-expand `~`:

```json
{
  "schemaVersion": 1,
  "namespace": "my-fleet",
  "machineId": "workstation-1",
  "endpoints": [
    "wss://gateway.example.com/gw"
  ],
  "auth": {
    "scheme": "jwt",
    "tokenFile": "/var/lib/aperture/my-fleet/gateway-token.jwt"
  },
  "wsHeaders": {
    "headersFile": "/var/lib/aperture/my-fleet/cf-access-headers.json"
  },
  "ssh": {
    "userPort": 22
  }
}
```

To designate a host as the **central Vault relay** for the fleet, add a `vaultRelay` block on that host's drop-in:

```json
  "vaultRelay": {
    "enabled": true,
    "service": "vault",
    "role": "user",
    "allowedPrincipals": ["operator"],
    "allowedMachines": ["workstation-1", "server-1"]
  }
```

Verify all namespaces are connected cleanly:

```bash
aperture gateway status --all --json
```

---

## 8. Pair a Knowledge Repository & Populate the Workbench

A **knowledge repository** (your private fleet/ops repo) holds the declarative blueprint that Switchframe, Gantry (`aperture maintain`), and the Aperture Workbench consume—keeping machine manifests and repo sources decoupled from `aperture-harness`.

### 8.1 Add declarative blueprints to your knowledge repo

1. **`config/aperture/loadout.json`** — Switchframe loadout bound via `loadout.source` in Switchframe's `config.json`:

   ```json
   {
     "format": 1,
     "defaults": {
       "apps": {
         "aperture-harness": {
           "gateway-connector": { "enabled": true },
           "vault-relay": { "enabled": true }
         }
       }
     },
     "machines": {
       "server-1": { "suites": [] },
       "workstation-1": { "suites": [] }
     }
   }
   ```

2. **`config/aperture/fleet.json`** — Discovered automatically by `aperture maintain` to generate `~/.ssh/config.d/60-aperture-gw-<namespace>.conf` for Gateway-tunneled SSH connectivity (if you also want a direct LAN fallback host when Gateway is unreachable, emit SSH fragments directly with `aperture gateway ssh-config --manifest <manifest.json>` where per-machine `directFallback` is supported):

   ```json
   {
     "schemaVersion": 1,
     "harnessId": "my-fleet-harness",
     "namespace": "my-fleet",
     "policy": "namespace-only",
     "gateway": {
       "endpoints": ["wss://gateway.example.com/gw"],
       "authScheme": "jwt",
       "carrier": "fallback-ws"
     },
     "machines": {
       "server-1": {
         "user": "operator",
         "roles": ["user", "admin"],
         "platform": "linux",
         "shortAlias": false
       }
     }
   }
   ```

### 8.2 Register Declared Repo Sources (`venueSources`) & Start AHP Workers

A fresh Gateway Hub starts with `Machines` online but `AHP Hosts: 0`, `Repo Sources: 0`, and `Venues: 0` until you declare Repo Sources and connect your AHP Host / Worktree Allocator:

- **Register a Repo Source (`venueSources.upsert`)** via the Gateway Control API (or automatically via `aperture ahp allocator --sources-file <json> --worktrees-root <dir>`):

  ```bash
  aperture gateway api --namespace my-fleet venueSources.upsert --params '{
    "sourceId": "knowledge-repo",
    "machineId": "server-1",
    "kind": "worktree-root",
    "repo": "my-org/knowledge-repo",
    "path": "/srv/repos/knowledge-repo",
    "defaultPrefix": "knowledge_repo",
    "platform": "linux"
  }'
  ```

- **Launch a containerized AHP Host & Worktree Venue Allocator** (see [`visions/ahp-hosts-and-venues.md`](../visions/ahp-hosts-and-venues.md)):
  - Note: `modules/ahp/cli.mjs` does **not** forward `wsHeaders` from a connector config, and direct `--gateway-ws` flags always send `scheme: "bearer"` rather than `scheme: "jwt"`. Pass `--connector-config` pointing to a LAN/internal connector JSON (`endpoints: ["wss://gateway.example.com/gw"]` resolved directly to your Section 6 LAN reverse proxy via split-horizon DNS—or `ws://aperture-gateway:8765/gw` on a shared private container network—bypassing Cloudflare Access while retaining `auth: { "scheme": "jwt", "tokenFile": "/var/lib/aperture/my-fleet/gateway-token.jwt" }`), and pass `--machine <machineId>` matching your canonical host ID so registered `venueSources` align cleanly:
  - `aperture ahp host --host-id ahp-host-1 --machine server-1 --workspace <dir> --base-dir <dir> --connector-config /var/lib/aperture/my-fleet/ahp-lan-connector.json`
  - `aperture ahp allocator --machine server-1 --sources-file <json> --worktrees-root <dir> --connector-config <connector.json> --authority-id my-fleet --host-fence-dir <shared-mount> --custody-attestation-key-file <key-file> --runtime-executable <copilot-runtime>`

Both the allocator and `aperture ahp venue` require:

- **Shared host storage.** Bind-mount one private host directory at `--host-fence-dir` (or set `APERTURE_HOST_FENCE_DIR`) in every Venue container on that host. Do not use isolated container volumes. Use the same `--authority-id` for each deployment that shares one Gateway. The identity selects a custody database; all Gateways on the host use the same workspace locks. A Venue cannot take a workspace that contains, or is contained by, another held workspace.
- **Enforced Linux containment.** Mount a private, writable cgroup v2 subtree in the Venue supervisor and set `APERTURE_VENUE_CGROUP_ROOT` to its path. The subtree must support `cgroup.kill` and remain available across allocator restarts. Supply the non-root workspace account with `APERTURE_VENUE_WORKER_UID` and `APERTURE_VENUE_WORKER_GID`. The supervisor must be able to run `setpriv` to drop to that account. Give the worker access to its workspace and runtime executable, but not to the cgroup subtree, custody directory, or supervisor credentials. Use `--runtime-executable` or `COPILOT_CLI_PATH` for the SDK-compatible executable. The shared worker account does not isolate sibling Venues from each other, so Venues expose checked file tools, not raw shells.
- **Host stop attestation.** Provision a private file with one random 256-bit key in hex for each machine. Pass the file to the supervisor with `--custody-attestation-key-file` or `APERTURE_CUSTODY_ATTESTATION_KEY_FILE`. In the Gateway config, map the canonical machine ID to its corresponding key file in `custodyAttestationKeyFiles`. Keep both files inaccessible to workers (mode `0600` on Linux). A Gateway token authorizes synchronization but is not proof that a writer stopped. If a machine's key is unavailable, the Gateway rejects that machine's releases but continues serving other machines.

Authority database defaults are specific to the Gateway's state file. If you used an earlier build with unscoped `resource-fence.sqlite` or `write-broker.sqlite` defaults, set `resourceFencePath` and `writeBrokerPath` to the existing databases for the Gateway that owns them before restarting. Do not share them with a second Gateway. Before upgrading a broker database, the Gateway writes a consistent snapshot to a sibling `.backups` directory and reports the path in `gateway-write-broker-migration-backup`.

The allocator reserves the destination before creating directories or running Git, and holds the reservation through any cleanup. A standalone Venue also reserves its destination before creating a missing directory. It gives the worker account ownership and access to the directories it creates. Make sure the worker can traverse existing parents; the Venue does not change them. Workspace keys preserve literal backslashes in POSIX filenames and normalize separators in Windows drive and UNC paths.

After an interruption, a replacement supervisor must obtain the shared SQLite guard before recovering a reservation or transferring a workspace lock. It must also verify that the old process boundary is empty. Keep the guard files with the lock files on the shared host mount. Existing lock files from earlier builds without guards cannot be recovered automatically; settle them under the earlier supervisor before upgrading. Recovery does not delete worktrees left by interrupted provisioning. After a Gateway authority change, the allocator restarts a stopped Venue only after the Gateway acknowledges the old release, admits fresh custody, and still lists a desired attachment.

The allocator checks bare and linked repository Git configuration before running Git. Remove repository-local credential helpers and executable filters before provisioning. The allocator tells Git to trust only the canonical source path for the current command. Set filesystem permissions separately: the worker needs read access to the source and write access to Git's worktree metadata and branch refs. Do not use a wildcard Git trust setting.

Projected file tools run as the contained worker account and open files relative to an already-open workspace directory. They reject symbolic links and credential paths, including credential directories selected as the workspace root. File tools support UTF-8 text up to 512 KiB. Calls on the same file path run one at a time. `create` does not overwrite existing files, and `edit` requires a single exact text match.

To take over a held workspace, an authorized Gateway administrator can use `aperture gateway api custody.takeover --params '{"resourceKey":"<key from fence.status>"}'`. The Gateway routes the request to the owning allocator. The allocator stops the old writer and verifies shutdown before transferring the lock to the signed-in operator. The request succeeds only after the Gateway accepts the old release and records operator custody. Retry with the same resource key if synchronization fails or the response is lost. If multiple allocators are registered for that workspace, also specify its `venueId`.

Operator custody stays held on restart or an authority change. After the operator stops all manual writers, that same operator can run `aperture gateway api custody.release --params '{"resourceKey":"<key from fence.status>","confirmStopped":true}'`. The allocator verifies the recorded process boundary before releasing the workspace. The boundary check does not replace the operator's confirmation for processes started outside Aperture. Do not delete locks from earlier builds that lack a recorded boundary; they require manual settlement on the host.

The Gateway reports forge-write execution as unavailable when no provider executor is configured. It does not record an intent in that case. Send a unique `idempotencyKey` with each `broker.grant` request and reuse it when retrying the same request. For accepted writes the broker stores the payload for recovery. When retrying a write with the same key, JSON object field order does not matter, but array order does. Older intents without a stored payload can match only the original fingerprint. The broker rejects recognizable credentials even in comment bodies and other free text. Supply only non-secret operation data; provider credentials must stay with the executor.

Keep the broker database and its `.executors.sqlite` companion file on the same shared volume. During startup, the Gateway recovers a pending write only after it obtains the executor lock. It marks the write `outcome-unknown` and does not send it again. An administrator can run `aperture gateway api broker.recover` on the Gateway that holds the writer lease, even when normal writes are blocked. Inspect the provider before using `broker.reconcile` to record the outcome. Intents created by older builds without an executor lock require offline stop verification; the Gateway does not guess whether those writes stopped.

---

## 9. End-to-End Verification Checklist

1. **Minimal `/healthz`:** `curl -sS https://gateway.example.com/healthz` returns strictly `{"ok":true}`.
2. **All namespaces healthy:** `aperture gateway status --all --json` reports `connected: true` for every configured namespace.
3. **Observatory populated:** `aperture gateway observatory --namespace my-fleet --json` reports expected online `machines`, `venueSources`, `hosts`, and `venues`.
4. **Browser SSO & CSRF checks:**
   - Open `https://gateway.example.com/ui` in a fresh browser profile (test both a LAN-DNS browser and a DoH-enabled browser such as Firefox).
   - Confirm automatic sign-in via Authelia OIDC and/or Cloudflare Access with **zero Bearer token prompt**.
   - Click **Validate All Connections** in the Observatory tab (`PASS gateway-hub`, `PASS gateway-state`).
   - **OIDC logout check (when `browserAuth.oidc` is enabled):** Confirm `POST /auth/logout` returns `200 {"ok":true}` and clears the Gateway OIDC session cookie. On a LAN OIDC-only path, reloading `/ui` redirects back to sign-in; when `browserAuth.edgeJwt` is also active via Cloudflare Access, reloading with a still-valid Cloudflare Access session re-authenticates via the edge JWT until you also sign out of your Cloudflare Access / upstream IdP session.
