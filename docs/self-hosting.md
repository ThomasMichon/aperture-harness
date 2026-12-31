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

`aperture gateway state backup` returns a JSON `backupPath` and, when Agenda
is configured, an `agendaBackupPath`. Keep both files together without
renaming them. To restore to a fresh state directory before starting the Hub,
run `aperture gateway state restore --backup-file <backupPath> --state-file
<new-state-path>`. The command refuses to overwrite either destination.
For a custom SQLite path, set `--agenda-store-path` when restoring or making
an offline backup with `--state-file`. Start the Hub with `gateway serve
--agenda-store-path <same-path>` or set `APERTURE_AGENDA_STORE_PATH` for both
restore and startup. The serve flag takes precedence over the environment and
the `agendaStorePath` setting in the Hub config.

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

On shutdown or configuration reload, the Gateway stops accepting connections and closes idle HTTP sockets. Admitted HTTP requests have up to 30 seconds to finish by default before the Gateway closes their connections.

### Back up and restore Gateway state

`aperture gateway state backup` returns a JSON `backupPath` and the available SQLite companions: `agendaBackupPath`, `forumBackupPath`, `agentQueueBackupPath`, `routinesBackupPath`, `forgeBackupPath`, and `computeBackupPath`. Run it on the active Gateway writer, not a standby. Keep the files together with their original names. The SQLite snapshots include committed updates; you do not need the live databases' WAL files. If the Gateway state contains assigned Agenda sessions, backup refuses to proceed without the Agenda database. Supply `--agenda-store-path` for an offline backup when Agenda uses a custom path.

Restore offline to unused state paths. The destination must not contain SQLite sidecar files (`-wal`, `-shm`, or `-journal`).

```bash
aperture gateway state restore <backup.json> --state-file <new-state.json>
```

For non-default Forum, Routines, or compute database paths, pass `--forum-store-path <forum.sqlite>`, `--routines-store-path <routines.sqlite>`, or `--compute-pool-db <compute.sqlite>` to state restore and offline state backups. To start the Hub on the restored files, set `forumStorePath`, `routinesStorePath`, and `computePoolStorePath` in its config, or use the corresponding `gateway serve` flags (`--forum-store`, `--routines-store-path`, and `--compute-pool-db`). State restore publishes the SQLite companions before Gateway state; it does not copy the separate Tier 2 object store. Encrypted whole-system backups also include the default compute database when it exists; use `--compute-pool-db` for a custom source. Whole-system restore writes it alongside the restored Gateway state so provisioning can recover its original intents and leases.

For a non-default Forge database, use `--forge-store-path` for restore and offline backups. To start the Hub on the restored database, set `forges.storePath` in its config or pass `--forge-store-file` to `gateway serve`.

On Windows, store Forge SQLite in a dedicated directory or an existing owner-only state directory. Gateway refuses to open Forge SQLite in a shared directory if securing it would change permissions on unrelated files.

Use a real directory for the compute SQLite database. Gateway rejects symbolic links for the database, its containing directory, and its SQLite sidecars during startup and backup.

On Windows, put compute SQLite in a dedicated directory or an existing owner-only state directory. Gateway restricts a dedicated directory, the database, and SQLite sidecars to the current account. It refuses a non-private shared directory rather than changing ACLs on unrelated files. Configure `--compute-pool-db` if the default state directory is shared.

Use real directories and files for the Agenda and Forum databases. Gateway rejects symbolic links at their database, directory, and SQLite sidecar paths.
Agenda and Forum snapshots are staged in owner-only directories before publication. On Windows this requires a filesystem with access-control lists and Windows PowerShell.

During Gateway handover, the standby defers opening Forum SQLite until it owns the writer lease. If the Forum database is unavailable after startup, Forum-bound workers stay fenced, but ordinary sessions remain available for repair.

Agent follow-ups live in `<statePath>.agent-queues.sqlite`. Use `agents.queue.list` on the current Gateway writer with `status: "returned"` to find work that needs reassignment. Listing does not initialize or repair the queue. Gateway returns unfinished work after it records that execution ended, even if a claim still needs settlement. A disconnect or a forced close with pending Host confirmations does not return work. Handoff, reorder, and reclaim return summaries; use the paginated queue list to inspect item details.

Session owners can stage ordinary follow-ups for another Task in a non-dedicated agent's queue. Enqueue, reassignment, and handoff honor both a mandatory dedicated-agent requirement and a dedicated assignment approved on the successor's Forum Task or its linked intake. If the configured Forum store cannot open, Gateway refuses the assignment rather than assuming ordinary placement. New follow-ups also inherit linked specialties, exit criteria, and priority, unless the request supplies these values. Gateway rounds an inherited priority to an integer and limits it to `0..100`. Retrying an identical keyed enqueue does not reapply later changes to the intake. Only an operator with Gateway admin authority can use `operatorOverride` to bypass a dedicated assignment constraint.

`agents.queue.next` activates one follow-up at a time. Same-Task activation requires a runnable session whose current Task matches its original admission. Gateway saves a verified legacy admission before it activates work. If it cannot verify or save the admission, use a fresh successor. Reassigning a Thread lease does not change the original admission. Before switching Tasks, finish, park, or return active queue items. Detach the predecessor's Venues, release its Task execution lease and claims, and revoke its mutation grants. Gateway checks the write broker for active grants and pending writes across repositories for both the predecessor's owner and its bound Bridge provider, if any.

Admit a fresh successor using only the new Task's authorized, sanitized handback. Pass the successor ID and attest to the isolation steps in `taskSwitchVerified`. Gateway verifies custody and checks every item that would move against the successor Task's dedicated assignment rules. It checks placement before requesting the Host reservation and again before committing the transfer. If the Host reply is lost, Gateway retries settlement on the original Host. After the Host confirms retirement or Gateway verifies an authenticated replacement, Gateway can settle the old reservation without changing committed work. A rolled-back transfer leaves the successor fresh.

An active follow-up can move only through a verified successor handoff. First, get Host confirmation that the predecessor has stopped or is suspended. The successor must hold the same Task execution revision under which the follow-up started. If the successor already has items, the handoff appends the incoming items after their positions, in the predecessor's position order. Marking active work `done` also requires a current Task lease at that revision. To park or return active work, first get confirmation that its worker has stopped or is suspended. Before removing an active item, park, return, or complete it. Supply a new `idempotencyKey` for each `agents.queue.next` or `agents.queue.handoffToSuccessor` request and reuse it only to retry that request. A retry replays the original result, not newly arrived work. The queue retains up to 256 replay results per session, caller, and operation for at most 24 hours; an expired key cannot run again. An empty `next` poll does not consume its key because it activates nothing.

Gateway state backups and encrypted whole-system backups include the queue database when present. A live state backup fails if the Hub explicitly configures `agentQueueStorePath`, the file is missing, and the Hub has no open queue database. Restore preserves waiting blockers and returned work, but discards live Host reservations from the archive and prevents their request keys from being used again. Backups with queues use format markers that make older restorers reject them instead of omitting the queue.

Use `--agent-queue-store-path` with offline `aperture gateway state backup` to select the source, or with offline `aperture gateway state restore` to select the destination. `gantry gateway backup` accepts the flag as a source override but requires the matching Tier 1 Gateway state in the same backup. `gantry gateway restore` does not accept a queue destination override. After a whole-system restore, point Gateway's `agentQueueStorePath` setting at the returned `agentQueueStorePath`, or use the default companion path next to the restored Tier 1 state.

Terminal `sessions.updateStatus` reports and terminal `sessions.upsert` calls for an existing session must include the observed session `expectedRevision`. This prevents a delayed report from closing a replacement session. Gateway returns follow-ups from an earlier session when it can verify that the ID was reused. A replacement with a new creation timestamp has its own queue activation history and must still pass the fresh Host admission checks. After a rollback, an older writer can reuse an ID without changing its creation timestamp. If Gateway cannot verify which session owns the follow-ups, it allows listing but blocks their use until execution ends and it can return them safely.

Stop a Bridge session on the satellite that hosts it. The built-in `command` and `stdio-ndjson` backends clean up the worker's process group on POSIX, even if its root exits first, but an empty process group does not prove that all descendants stopped. On Windows, Bridge gives buffered output 50 ms to drain after root exit, then disconnects any pipes that remain open. If a command times out, is cancelled, or loses its input pipe, Bridge waits for root exit and any required process-group cleanup before failing the turn. It does the same if a `stdio-ndjson` worker exits unexpectedly, loses its input pipe, or produces an oversized response. If that cleanup cannot be confirmed, Bridge retries the stop with delays of up to 30 seconds and keeps renewing the dispatch lease until it confirms cleanup.

On both platforms, the built-in backends can run ordinary sessions and dispatched Tasks, but they can only report root process exit. A custom backend without verified containment must return `rootExited: true` from `close()` only after it confirms that the root process has exited. To assign follow-ups with `agents.queue`, use a custom backend that verifies shutdown of the entire worker boundary and declares `verifiableStopBoundary: true`. The satellite leaves tasks unclaimed if it cannot host the requested backend or session, or if Gateway does not yet support `bridge-boundary-v1` for the built-in backend.

Gateway binds queue-capable sessions to their authenticated provider principal. Older sessions without that binding cannot receive follow-ups until a fleet-authorized satellite verifies the binding or the session is recreated. If a session creation reply is lost, the satellite checks the exact creation attempt before reporting a stop. If Gateway does not accept a suspension or terminal report, the satellite retries after registration is restored with a delay of up to 30 seconds. After a root-only close, retrying `sessions.close` without host confirmation returns the existing record with `hostClosed: false` and does not settle claims.

An authenticated Bridge suspension with verified shutdown lets Gateway verify a handoff or a later close. Suspension alone keeps the queue assigned. Gateway returns the queue only after it records the end of the session. A permanent stop supersedes a pending suspension. On permanent drain, the satellite keeps its registration until Gateway has recorded all stops or confirmed those sessions are gone. It releases each dispatch lease after the backend stops and local cleanup succeeds, without waiting for other backends or for Gateway to accept the stop report.

An AHP Host checks for missing sessions when its control provider registers, including after reconnects. If a Bridge satellite crashes, a fleet operator can call `sessions.reportUnrecoverable` only after verifying that the satellite permanently terminated and the entire worker execution boundary stopped. Verify the container, cgroup, or host boundary, including any workers that could outlive the satellite. Use `reason: "bridge-instance-terminated"`, the current `expectedRevision`, the bound `bridgeInstanceId`, `terminationConfirmed: true`, `workerBoundaryStopped: true`, and a `terminationEvidence` reference for those checks. If the reply is lost, retry the same report with its original revision. Gateway rejects new reports while that same satellite is registered. A disconnect or the satellite process exiting alone is not sufficient. This report returns follow-ups without settling the session's separate claims.

Gateway can be upgraded before Bridge. An older Bridge satellite can still report `closed` without a revision if the session has no instance binding and Gateway verifies that its queue has no outstanding work. Gateway refuses new assignments to those older satellite sessions. A state-only session that uses the default `bridge` provider label does not need satellite confirmation.

Offline `aperture gateway state session-upsert --state-file` checks the queue before creating a missing session, reusing an existing terminal session ID, or changing the owner of a live session. It returns old work without changing its owner or machine scope, and refuses live owner changes while work remains. Pass `--agent-queue-store-path` if the queue uses a custom path. If offline verification or return fails, use the live Gateway to resolve the outstanding work before retrying.

On Windows, keep Gateway state in an owner-only directory so SQLite can protect its sidecar files. A Gateway that encounters a newer queue schema leaves the database untouched and reports the mismatch under `agentQueues` in its health response. If only a session record uses a newer schema, authorized callers can still list its queue but cannot make queue writes that rely on that session.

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
- **Enforced Linux containment.** Mount a private, writable cgroup v2 subtree in the Venue supervisor and set `APERTURE_VENUE_CGROUP_ROOT` to its path. The subtree must support `cgroup.kill` and remain available across allocator restarts. Supply the non-root workspace account with `APERTURE_VENUE_WORKER_UID` and `APERTURE_VENUE_WORKER_GID`. The supervisor must be able to run `setpriv` to drop to that account. Give the worker access to its workspace and runtime executable, but not to the cgroup subtree, custody directory, or supervisor credentials. Use `--runtime-executable` or `COPILOT_CLI_PATH` for the SDK-compatible executable. Venue file tools check every path they access. Shell tools still require both a dedicated worker account and an isolated container.
- **Attach and use multiple Venues.** Call `aperture_venues_attach` with a `venueId`, an array of `venueIds`, or `targets` such as `[{ "venueId": "repo-docs", "prefix": "docs" }]`. The result lists available tools for each Venue. Pass the returned handle as `venue` to a static tool such as `venue_view`. If a Venue cannot accept a static tool's full argument schema, the result lists that tool's `<prefix>_<tool>` fallback and the reason in `schemaDrift`. A batch starts one continuation turn only if the callable tools or guidance change. Older Hosts continue to receive prefixed tools.
- **Search results can be partial.** When a Venue search reports that it reached its budget, narrow the path or pattern and run it again. An empty partial result does not mean there are no matches.
- **Reserved Venue prefixes.** Hosts with static `venue_*` tools cannot attach a Venue as `venue` or `venue_read`. If an older attachment used one of those prefixes, detach it and attach it with a different prefix.
- **Host stop attestation.** Provision a private file with one random 256-bit key in hex for each machine. Pass the file to the supervisor with `--custody-attestation-key-file` or `APERTURE_CUSTODY_ATTESTATION_KEY_FILE`. In the Gateway config, map the canonical machine ID to its corresponding key file in `custodyAttestationKeyFiles`. Keep both files inaccessible to workers (mode `0600` on Linux). A Gateway token authorizes synchronization but is not proof that a writer stopped. If a machine's key is unavailable, the Gateway rejects that machine's releases but continues serving other machines.

Authority database defaults are specific to the Gateway's state file. If you used an earlier build with unscoped `resource-fence.sqlite` or `write-broker.sqlite` defaults, set `resourceFencePath` and `writeBrokerPath` to the existing databases for the Gateway that owns them before restarting. Do not share them with a second Gateway. Before upgrading a broker database, the Gateway writes a consistent snapshot to a sibling `.backups` directory and reports the path in `gateway-write-broker-migration-backup`.

`aperture gantry gateway backup` includes consistent snapshots of both authority databases when it finds them beside the Gateway state. Pass `--resource-fence-db` and `--write-broker-db` with the actual database paths if the Gateway uses custom paths or if the backup runs outside the Gateway's container and sees a different state path. The smaller `aperture gateway state backup` does not include these databases.

When starting a whole-system restore manually, keep `recovery-state.json` beside its matching state file, or specify the recovery file with `--recovery-state`. Gantry deployment sets this path automatically. The restored Gateway keeps workspace holds and broker write history when the archive includes them. Even if the archive has no authority snapshots, the Gateway does not admit authority writes until reconciliation confirms that the prior Gateway is stopped or fenced and its grants are revoked. Reconcile writes marked `outcome-unknown` with the provider before retrying them.

If the Gateway finds a malformed or unreadable recovery file beside its state file, or if an explicitly configured recovery file is missing or unreadable, it stays available for diagnostics. The same restriction applies when a recovery file does not identify its Tier 1 state or when an explicitly configured recovery file names a different state file. The Gateway does not open replacement authority databases or admit authority writes. Restore the recovery file from the same archive and restart the Gateway. If the archive has no Tier 1 state, use a whole-system archive with the matching Tier 1 state to resume authority writes. Do not remove the recovery file or its setting to unblock a restored Gateway.

If a database named in the recovery file is missing, the Gateway reports it in a `gateway-authority-unavailable` event and stays available for diagnostics with authority writes disabled. Restore the missing database from the same archive before restarting.

Before overwriting an existing authority database, stop every Gateway that has it open. Restore refuses to proceed while an authority database in the target directory is in use and blocks new opens until publication finishes. Keep `.authority-restore.sqlite` beside the authority databases; do not delete it to force a restore.

The allocator reserves the destination before creating directories or running Git, and holds the reservation through any cleanup. A standalone Venue also reserves its destination before creating a missing directory. It gives the worker account ownership and access to the directories it creates. Make sure the worker can traverse existing parents; the Venue does not change them. Workspace keys preserve literal backslashes in POSIX filenames and normalize separators in Windows drive and UNC paths.

After an interruption, a replacement supervisor must obtain the shared SQLite guard before recovering a reservation or transferring a workspace lock. It must also verify that the old process boundary is empty. Keep the guard files with the lock files on the shared host mount. Existing lock files from earlier builds without guards cannot be recovered automatically; settle them under the earlier supervisor before upgrading. Recovery does not delete worktrees left by interrupted provisioning. After a Gateway authority change, the allocator restarts a stopped Venue only after the Gateway acknowledges the old release, admits fresh custody, and still lists a desired attachment. A standalone Venue instead settles its custody and disconnects so that its supervisor can restart it.

The supervisor removes unused guard files only when it can acquire the old SQLite lock and no workspace lock or pending transfer references it. Workspace locks written by newer Gateway versions may block older supervisors; use a version that understands the lock rather than deleting it.

The allocator checks bare and linked repository Git configuration before running Git. Remove repository-local credential helpers and executable filters before provisioning. The allocator tells Git to trust only the canonical source path for the current command. Set filesystem permissions separately: the worker needs read access to the source, write access to Git's worktree metadata and branch refs, and permission to create a worktree in an existing destination parent. The allocator does not change ownership of existing parents. Do not use a wildcard Git trust setting.

The allocator resolves links in a configured static source path before launching the Venue. Projected file tools run as the contained worker account and open files relative to an already-open workspace directory. They reject symbolic links in worker-supplied paths and block credential directories, even if selected as the workspace root. They also block `.git-credentials` and `git/credentials` under a Git config directory. File tools support UTF-8 text up to 512 KiB. Calls on the same file path run one at a time. `create` does not overwrite existing files, and `edit` requires a single exact text match. On normal shutdown, the Venue stops accepting calls and gives admitted helpers up to three seconds to finish by default. When the Venue detects custody revocation, it stops helpers without waiting for this drain.

Each Venue creates private SDK state and a private worker home. It removes only the state tree it created, and only after verifying that its processes stopped.

To take over a held workspace, an authorized Gateway administrator can use `aperture gateway api custody.takeover --params '{"resourceKey":"<key from fence.status>"}'`. The Gateway routes the request to the owning allocator. The allocator stops the old writer and verifies shutdown before transferring the lock to the signed-in operator. The request succeeds only after the Gateway accepts the old release and records operator custody. Retry with the same resource key if synchronization fails or the response is lost. If multiple allocators are registered for that workspace, also specify its `venueId`.

Operator custody stays held on restart or an authority change. After the operator stops all manual writers, that same operator can run `aperture gateway api custody.release --params '{"resourceKey":"<key from fence.status>","confirmStopped":true}'`. The allocator or standalone Venue provider verifies the recorded process boundary before releasing the workspace. A standalone provider continues to accept custody requests while operator custody is held, but does not accept tool calls. Restart the standalone Venue after release to start a fresh worker. The boundary check does not replace the operator's confirmation for processes started outside Aperture. Do not delete locks from earlier builds that lack a recorded boundary; they require manual settlement on the host.

The Gateway reports forge-write execution as unavailable when no provider executor is configured. It does not record an intent in that case. Send a unique `idempotencyKey` with each `broker.grant` request and reuse it when retrying the same request. For accepted writes the broker stores the payload for recovery. When retrying a write with the same key, JSON object field order does not matter, but array order does. Older intents without a stored payload can match only the original fingerprint. The broker rejects recognizable credentials in operation text and strips them from provider receipts without changing the confirmed outcome. Supply only non-secret operation data; provider credentials must stay with the executor.

Use a repository identifier such as `owner/repo` or a URL without embedded credentials. The broker accepts the conventional `ssh://git@…` Git remote form but rejects passwords and other embedded login values in grant and write identifiers.

Keep the broker database and its `.executors.sqlite` companion file on the same shared volume. During startup, the Gateway recovers a pending write only after it obtains the executor lock. It marks the write `outcome-unknown` and does not send it again. An administrator can run `aperture gateway api broker.recover` on the Gateway that holds the writer lease, even when normal writes are blocked. Inspect the provider before using `broker.reconcile` to record the outcome. Intents created by older builds without an executor lock require offline stop verification; the Gateway does not guess whether those writes stopped.

### 8.3 Run Automated Routines

- Register a routine with `routines.register` and supply either a stable `routineId` or an `idempotencyKey`. Use the same key and inputs to retry a registration after a lost response. Use `routineId` to update a registered routine. For a schedule, set `triggerKind` to `schedule` and supply a five-field numeric UTC `scheduleCron`, such as `0 9 * * 1-5`. The active Hub checks the current UTC minute; it does not replay past schedule slots. For an external trigger, call `routines.startOccurrence` with a stable event ID as `scheduleSlotKey`.
- A routine admits one occurrence at a time by default. Set `maxConcurrentOccurrences` from 1 to 20 to change the limit. The Hub skips starts at capacity instead of queuing them. A completed occurrence still counts until its Host session closes.
- If a routine has concurrent occurrences, its status reflects the remaining active work. An unresolved escalation takes precedence over running or waiting occurrences.
- The Hub records admitted schedule slots before contacting Hosts. It dispatches new starts separately from retry work. The Hub reports start failures with the routine ID and UTC slot.
- An occurrence runs only after its AHP Host acknowledges both session creation and the initial assignment. Set `instructions` when you register the routine. The Hub sends those instructions with the declared exit criteria. If an acknowledgment is lost, it retries on the original Host with the same session and assignment keys.
- If you supply an `idempotencyKey` to `routines.startOccurrence`, reuse it only for the same routine and slot. The Hub rejects that key for any other occurrence.
- Define at most 20 `exitCriteria`, with a unique `id` (or `kind`) for each check. A trusted producer calls `routines.evaluateOccurrence` with `occurrenceId`, `executionRevision`, `artifactRevision`, and evidence such as `{"evidenceId":"check-run-42","checks":{"required-checks":"passed"}}`. Check states are `passed`, `failed`, `pending`, and `unavailable`. Reuse the same `evidenceId` when redelivering an observation. Send a new ID for a new upstream observation, even if its check states have not changed. If the Hub returns `backoff`, wait until the occurrence's `nextBackoffAt` before resending.
- Review progress in **Slow-Chat Inbox → Automated / Routines**. Actionable exceptions and Steering Cards appear in **Operator Inbox**. Submit a Steering Card response to save it and proceed to the next card. If advancement fails after a response was saved, select **Continue Triage** without re-entering the response.
- Use `inbox.upsert` with the item ID and only the fields to change. The Gateway keeps the existing values and document fields you omit.
- Passing evidence cancels remediation that has not been delivered. The Hub confirms session closure before releasing ownership claims. If closure fails, the Operator Inbox shows the session and error until closure succeeds. Settle or transfer claims if the exception requests it. The Hub retries closure without rerunning the work.
- After three failed Host deliveries for one remediation, the Hub stops automatic retries and shows one exception. Fix Host connectivity, then call `routines.retryRemediationDelivery` with the occurrence ID to retry with the original dispatch key.

### 8.4 Back Up and Restore Routine State

`aperture gateway state backup` returns `backupPath` and, when the routines database exists, `routinesBackupPath`. Run a live backup on the active writer, not a standby Hub. Keep both files together. The SQLite snapshot includes committed changes without requiring a copy of the live `-wal` or `-shm` files.

To restore on a fresh Host, use `aperture gateway state restore <backup.json> --state-file <new-state.json>` before starting the Hub. Do not replace only one file from a different backup.

The restored SQLite backup pauses routine starts and retries. The Operator Inbox shows a recovery notice. You can still read the Inbox and repair sessions and ownership claims while the hold is active.

1. Call `routines.recovery.status` to get the `recoveryId` and the occurrences that need review.
2. Fence the previous Gateway. Check the live Hosts and forges for work done after the backup. Settle or transfer claims and stop any workers for the restored occurrences. Use the inspection and repair APIs if the records do not match.
3. Call `routines.recovery.reconcile` with the `recoveryId`, `priorGatewayFenced: true`, `hostAndForgeReconciled: true`, a `settledOccurrenceIds` list, and a short `evidence` note. This records your verification and prevents restored starts and remediation from replaying. Gateway does not verify the forge on your behalf.
4. Call `routines.recovery.resume` with the same `recoveryId`. Unattended scheduling starts with the next UTC slot and skips older slots.

For backups created before the recovery hold was added, do not start the Hub on the old files. First make a new backup from the old pair offline with `aperture gateway state backup --state-file <archived-state-file>` (with its SQLite companion next to it). Restore the new pair.

---

### 8.5 Route incoming messages

Submit a message with `intake.submit`. Gateway proposes a direct answer, a new Forum Thread, or input to an existing Thread. Use `intake.get` or `intake.list` to inspect the proposal. Use `intake.decide` with the item's `expectedRevision` to approve, override, or dismiss it. Include an `idempotencyKey` on each submission and decision. To retry after a lost response or a dispatch failure, send the same request with the same key.

A direct answer does not create a Thread. Include `answerText` when approving or overriding to a direct answer if the answer is already available. Otherwise, use `intake.completeAnswer` with the committed item's current `expectedRevision` and an `idempotencyKey`. For an existing Thread, a reply does not supersede its execution; a steer can supersede an active execution revision. If a steer returns `pendingQuiescence: true`, retry the same submission or decision with its original idempotency key. A new task creates a Thread, not a running worker.

All three routes require approval by default. A Gateway admin or the configured sole operator can use `intake.policy.set` to enable `auto_route` for one category at a time, but only with fleet-wide access. Use `intake.policy.get` to find the current policy revision. Set `minConfidence` in the range from 0 to 1. Set `requirements.requireApproval` on a submission to keep the approval gate regardless of policy.

Use `intake.tuning.list`, `intake.tuning.summary`, or `intake.tuning.export` to inspect decisions without exporting full messages, answers, or requirement text. Automatic decisions count as approvals and are also labeled `autoRouted`. A dismissal has no chosen route and does not add a confusion-matrix entry.

When intake refers to a Forum Thread, Gateway checks the Thread's machine scope even if the request omits `machineId`. This check also applies to candidate Threads, tuning data, and change events. A continued task can receive intake text only when its Thread has the same owner and covers the full intake machine scope. Forum retains that scope after dispatch, even if a worker moves. Listing, creating, or answering a Steering Card requires access to its parent Thread. Gateway sends Forum events only to subscribers who can read the parent Thread.

Gateway stores intake beside its state file as `<state-file>.intake.sqlite`. State backups copy it beside the JSON backup, and whole-system backups include it in the encrypted archive. Keep the matching SQLite snapshot with the JSON backup to restore intake items, decisions, policy, and retry keys together. If you use a custom path, set `routingIntakeStorePath` in the Hub config or pass `--intake-store-path` to `gateway serve`, offline state backup and restore, and `gantry gateway backup`. On Windows, keep these files in an owner-only directory. `intake.tuning.export` cannot restore intake state.

### 8.6 Detach or resume a worktree Venue

Set `disposeIfClean: true` on `venues.detach` or `sessions.stop` to let the allocator remove a worktree after its Venue stops writing to it. The allocator checks the Git ref selected at provisioning. It keeps the worktree and its ownership claim if it finds local changes, commits missing from the verified ref, or any other reason it cannot confirm safe removal.

Before asking the allocator to remove a worktree during `sessions.stop`, the Gateway saves the Venue information needed to resume it. If a later detach fails, retry the stop. The earlier worktree remains in the saved list for replacement on resume.

The allocator ignores Git environment overrides. Immediately before removal, it checks again for in-progress Git operations, undeclared ignored files, and `assume-unchanged` or `skip-worktree` flags that can hide local edits from `git status`. If the allocator cannot recover the repository anchor after a restart, it leaves the worktree and reports that disposal is unconfirmed.

If `sessions.close` retained a worktree claim, an explicit `venues.detach` with `disposeIfClean: true` can still settle it after the session closes. The allocator must confirm removal before the Gateway releases the claim.

When a Venue detaches, it stops accepting new tool calls and cancels reconnects for that lease. It waits for admitted tool calls and subscription cleanup before confirming detach, even on a retry. The Venue keeps a bounded set of recent revocations and rejects lease IDs at or below its revocation cutoff. If it cannot prove a lease is newer, get a fresh lease from the Gateway.
Local expiry also stops the projection, but a later Gateway renewal can restore the same lease. A deliberate detach cannot be undone by renewal.

The external cache pool limits stored bytes and artifact count separately for each combination of trust scope, platform, and toolchain. Even an empty artifact takes one entry. If a write would exceed either limit, the pool evicts the least recently used entries in that scope only.

`sessions.resume` reattaches preserved Venues and provisions replacements for cleanly removed worktrees when the saved repository and ref are available. The saved checkout ref reconstructs the worktree; the original upstream ref still controls whether it is safe to remove. If a replacement cannot be attached, the response lists its repository and ref in `reprovisionRequired`. The session keeps those descriptors for a later attempt.

The Host disconnects the runtime without deleting its logs, then marks the log terminal. If the Session Logging producer uses nondefault paths, pass `--session-state-dir`, `--session-log-spool-dir`, and `--session-log-scope` to `aperture ahp host` to make it use the same source and cursor as the producer. If the Host cannot report a boundary, a close request can supply one with the session ID as `sourceId` and the producer's exact `scopeKey`.

The Gateway automatically checks whether detached sessions can be retired. It pauses these checks during Safe-Start Recovery. An active session can retire when the Host confirms it is idle and has no queued turns. An open standalone worktree claim blocks retirement until the allocator verifies and disposes of the worktree, or the claim is explicitly settled or transferred. Suspended sessions stay resumable unless their explicit suspension deadline expires.

If the Gateway restarts during idle retirement, its next sweep retries the recorded close request. The current Host can return its saved acknowledgment without reopening the session. After it confirms a Forum worker closed, the Gateway releases that worker's Forum lease. The Thread keeps its contract and resource claims, and can admit a replacement worker.

If `sessions.close` cannot confirm whether the Host closed the session, the Gateway leaves it `draining` and blocks new work. Retry `sessions.close` to confirm the outcome.

While a session is `draining`, the Host refuses reconnects, but an authorized reporter can update the dirtiness of an existing claim without changing its owner or resource. If a standalone claim becomes dirty before the Host acknowledges idle retirement, the session stays `draining`. Settle the claim, then retry `sessions.retireIdle`.

After a forced close, retry `sessions.close` when the remaining Hosts are available. The Gateway blocks `/state` reclamation until every pending Host confirms closure, even if the log receipt is complete. If session state moved to a new Host, only that Host can report the terminal log boundary. If it confirmed closure without a boundary, supply the fallback `terminalBoundary` after all Hosts confirm closure. Verified log batches can cover records intentionally omitted by sanitization, but unresolved gaps still block reclamation.

To save a Thread handback, pass the current worker's `sessionId` and the Thread's current `revision` as `expectedRevision` to `threads.handback` or `threads.upsert`. If you also pass `expectedExecutionRevision`, it must match the current execution generation. For a Forum Thread, use `threads.handback` with the custody record's `revision` and the Forum Thread's `executionRevision`; both are required. Save the handback before moving the execution lease to another worker.

To assign or clear an existing Thread's worker lease, pass its current `revision` as `expectedRevision`. Use `threads.archive` to archive a Thread, and pass `expectedRevision` if it has a worker lease. If the change conflicts, read the Thread again before deciding whether to retry.
Supply a stable `threadId` when creating a Thread, and reuse it if you retry the request.

A worktree provisioned for a Forum worker belongs to the worker's current Forum Thread. The topology shows the worker and execution revision from the Forum store, and Focus Orbit still shows Thread-owned resources and their connections when no worker is active. After the Host confirms closure, `sessions.close` releases the worker's Forum lease, including on a retry. The Thread keeps its worktree claims and can admit a replacement worker.

## 9. End-to-End Verification Checklist

1. **Minimal `/healthz`:** `curl -sS https://gateway.example.com/healthz` returns strictly `{"ok":true}`.
2. **All namespaces healthy:** `aperture gateway status --all --json` reports `connected: true` for every configured namespace.
3. **Observatory populated:** `aperture gateway observatory --namespace my-fleet --json` reports expected online `machines`, `venueSources`, `hosts`, and `venues`.
4. **Browser SSO & CSRF checks:**
   - Open `https://gateway.example.com/ui` in a fresh browser profile (test both a LAN-DNS browser and a DoH-enabled browser such as Firefox).
   - Confirm automatic sign-in via Authelia OIDC and/or Cloudflare Access with **zero Bearer token prompt**.
   - Click **Validate All Connections** in the Observatory tab (`PASS gateway-hub`, `PASS gateway-state`).
   - **OIDC logout check (when `browserAuth.oidc` is enabled):** Confirm `POST /auth/logout` returns `200 {"ok":true}` and clears the Gateway OIDC session cookie. On a LAN OIDC-only path, reloading `/ui` redirects back to sign-in; when `browserAuth.edgeJwt` is also active via Cloudflare Access, reloading with a still-valid Cloudflare Access session re-authenticates via the edge JWT until you also sign out of your Cloudflare Access / upstream IdP session.
