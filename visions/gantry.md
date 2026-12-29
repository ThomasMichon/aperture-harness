# Gantry: Multi-Machine & Container Fleet Manager

Part of the [Aperture Harness vision](README.md).

## Four-layer platform model

Aperture separates installation, container/machine orchestration, service routing/global state, and compute/transport plumbing into four clean layers:

1. **Switchframe** keeps **Gantry** (and the rest of the 4-piece host substrate) updated atomically across host machines using immutable slots, short Windows `MAX_PATH`-safe roots, zero-dependency host suites, and zero-UAC silent updates.
2. **Gantry** is the multi-machine and container fleet manager and auto-deployer—a lightweight, declarative orchestrator that keeps machines reachable and containerized roles (Gateway, Bridge, Chamber, MCP proxies, Search/Chronicle) running at their desired immutable image digests across selectable OCI runtimes (**Podman** preferred, **`nerdctl`**, or **Docker**, governed by layered `allowedEngines` policy).
3. **Aperture Gateway** is the **primary role** created, deployed, and managed by Gantry—hosting the fleet's named tunnel hub and central global state store (`authority`) on an always-on Linux machine while connecting operator workstations (`gateway connect`).
4. **Machine drivers, machine configurators, and transport carriers** plug into Gantry so cloud compute provisioning, machine lifecycle, and network traversal stay decoupled from Gantry's core reconciler and from any single organization.

## Pluggable machine drivers & transport carriers

Gantry keeps **compute provisioning** separate from **network transport**:

- **Machine / compute drivers** implement a compact, repeat-safe lifecycle contract (`list`, `inspect`, `ensure`, `start`, `stop`, `create`, `delete`, `exec`):
  - **Built-in public drivers:** `local` (current host) and `ssh` (standard OpenSSH Linux host with strict host-key verification).
  - **External CLI drivers & machine configurators:** Consuming harnesses (such as organization-specific cloud dev-environment suites) supply external JSON-over-stdout drivers discovered opportunistically from Switchframe's active suite slots—keeping org-specific CLIs completely outside public `aperture-harness` while letting users and agents invoke Gantry directly.
- **Transport / ingress carriers** traverse private networks with zero static localhost ports:
  - Direct TLS / internal LAN DNS with external HTTPS tunnel fallback (such as **Cloudflare Tunnel**),
  - Public **Azure Bastion** ephemeral-port tunnels (`az network bastion tunnel`) and pinned SSH local forwards for loopback-only targets,
  - Any companion `stdio-cmd` carrier speaking length-prefixed `aperture-gw/1` frames.

## Knowledge Repo as Declarative System Blueprint & Tiered Provisioning

Aperture cleanly separates **slow-moving source authorization** (the operator's Blueprint) from **dynamic runtime allocation** (Gateway live state):

- **Knowledge Repo as Master Blueprint:** The operator's private Knowledge Repo serves as the declarative blueprint for their entire system—declaring the master machine inventory, approved Venue Sources (repositories with explicit roles and worktree/container policies), OCI container image templates, cloud compute profiles, standing agent roles, charters, behavior overrides, and Routine registrations.
- **Gateway owns live allocations:** Gateway tracks live runtime instances, ephemeral containers, dynamic worktrees, active leases, observed health, and provisional provisioning operations—preventing Git churn in the Knowledge Repo. Removing a declaration from the Blueprint stops *new* allocations without silently deleting live assets.
- **Explicit Blueprint expansion:** Commissioning any declared space is a single tool call. Wiring a brand-new repository or compute class into the Blueprint requires explicit operator authority (approving canonical source identity, account binding, and role, committing the Blueprint amendment, and reconciling Gateway).

### Tiered Compute Provisioning Model

Compute provisioning spans three friction tiers—keeping routine container churn instant while safely wrapping billable or interactive cloud VMs:

| Tier | Workload Examples | Provisioning Contract |
|---|---|---|
| **Tier A — Trivial / Autonomous** | Repo worktrees of declared repos; new containers from declared OCI image templates. | Single-call autonomous commissioning; expected to spin up and tear down continuously with zero operator prompts. |
| **Tier B — Quota / Permission-Gated** | Cloud Linux dev-environment VMs via pluggable compute drivers. | Autonomous within declared quota and explicit operator permission grants; surfaces a Steering Card if quota or grant is exhausted. |
| **Tier C — Guided Programmatic Wrapper** | High-friction cloud VMs (such as enterprise virtual workstations requiring interactive browser sign-in, MFA, and initial OS bootstrap). | Encapsulated in a programmatic wrapper: the agent initiates the operation, hands the operator **only** the irreducible interactive login/bootstrap prompts, and automatically receives the provisioned machine handle to finish onboarding and Blueprint registration. |

- **Record cloud creation intent before spending (Tier B & C):** Before invoking any billable cloud provider create call, Gateway durably records the authorized creation attempt, budget/quota scope, expiry, and provider correlation ID. If the wrapper crashes, restarts, or is abandoned mid-provision, Gateway reconciles against the provider before retrying (preventing duplicate billable VMs), resumes enrollment if healthy, applies preauthorized cleanup to positively identified unused provisional VMs, or surfaces one actionable billing exception (noting that a stopped VM is not necessarily zero-cost). Neither stale Blueprint state nor an orphaned provisional VM ever blocks Gateway startup or operator-directed repair.
- **Gate spend on a known estimate:** When neither the request nor the profile supplies a valid estimate, Gateway returns a Steering Card instead of reserving zero cost. Interactive authorization cannot create compute after the intent expires.
- **Require repeat-safe billable requests:** A new billable request supplies an idempotency key. A continuation can use its resume token alone. An expired interactive attempt needs renewed authorization and a new key, even if the provider confirms that no resource exists.
- **Keep provider routing and creation inputs bound to the attempt:** Reconciliation, continuation, and cleanup use the original provider machine and driver role. Profile edits do not change the template or scopes of an existing intent. Keep budget and capacity reserved until an unsent request or terminal provider absence is confirmed. A lookup miss alone does not rule out a late create.

## Declarative fleet reconciliation & safe container cutover

An operator describes machines, namespaces, and desired containerized roles in a declarative fleet specification (layered from the consuming harness overlay and operator knowledge/config repo):

- **One-shot and optional continuous sweep modes:** Operators and agents run explicit one-shot reconciliation (with `--dry-run` planning), or enable an optional resident sweep on controller-role machines that reacts to upstream harness/config-repo updates.
- **Machine readiness & OCI runtime policy gate:** Gantry ensures each target machine is running through its driver before container operations, and enforces the active `allowedEngines` policy. When no allowed OCI runtime is installed on a host, installing one surfaces as an explicit sequenced gate (such as Linux `sudo` installation).
- **Deterministic idempotency & immutable image-digest pinning:** Before touching any healthy container, Gantry hashes the role's image digest, runtime configuration, mounts, ports, and namespace. Re-running reconciliation when the live container already matches returns `unchanged`. Managed resources carry namespace ownership so distinct harnesses never overwrite each other's containers or configs.
- **Safe cutover with instant image rollback:** Replacement images are built or pulled before stopping the running container, and runtime configuration is written per revision so rollback restores the previous container and untouched config immediately if startup or live `/healthz` verification fails.
- **Non-destructive auto-convergence vs. unified batched maintenance:** Routine non-destructive convergence (image updates, config refreshes, safe non-admin declarative queue items, bounded managed-image pruning) runs hands-off. Elevated host prerequisites (such as installing an allowed OCI runtime, enabling system OpenSSH Server, syncing administrator authorized keys, initializing local admin signing keys, or running trusted self-bootstrap/recovery scripts) and Switchframe sequenced gates accumulate in each machine's sync-backed maintenance queue (OneDrive on Windows by default) and drain through **one non-admin local command per machine** with **at most one elevation prompt per batch**—see [Unified Machine Setup & Maintenance](maintenance.md).

## Dynamic config pickup across Switchframe suites, harnesses, and knowledge repos

When Switchframe manages `aperture-harness` alongside a consuming harness and an operator's knowledge/config repo:

- **One-off tool calls** discover registered Switchframe suites and read their active slot's declared overlays opportunistically at startup, invoking companion drivers through each suite's stable outer `bin/` stub (never versioned slot paths, never requiring callers to alter `PATH`).
- **Long-running services** watch their configuration files and upstream suite/config-repo pointers via `fs.watch` plus a backup check, reloading in-process (or entering standby if temporarily invalid or elected dormant) without manual restarts.
