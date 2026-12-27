# Unified Machine Setup & Maintenance: Sync-Backed Queues and Single-Prompt Elevation

Last revised: 2026-12-27

Part of the [Aperture Harness vision](README.md) and realized inside [Gantry](gantry.md).

## Purpose & Intent

An operator manages a fleet of Windows, macOS, and Linux machines without performing manual per-host tweaks, copy-pasting setup instructions, or answering repeated elevation prompts whenever system-level requirements evolve.

Routine software updates and safe user-space configuration converge silently in the background through Switchframe and Gantry. On the operator's side, every machine lifecycle action collapses to **two clear operator entrypoints**—a one-time convergent **bootstrap / setup** and ongoing **maintenance**—with all setup pathways leading to the exact same final desired state:

1. **Convergent Bootstrap / Setup (first-time onboarding, fleet repeat, or disaster recovery):**
   - **System-generated sync-root bootstrap scripts (`aperture gantry bootstrap-scripts emit|status|receipts`):** From an already-configured host, Gantry derives a portable, secret-free spec and atomically emits `<SyncRoot>/scripts/bootstrap-windows.ps1`, `bootstrap-posix.sh`, and a SHA-256 `bootstrap-manifest.json`. Invoking the script on a new or recovered machine installs/reconciles Switchframe, enrolls declared suites and loadout/knowledge sources, configures the local Gateway connector (on-demand token acquisition, zero secrets in sync root), ensures a local Ed25519 SSH client keypair, persists `syncRoot` and canonical `machineId` in `~/.aperture/maintenance.json`, publishes a non-secret `state/<machineId>/bootstrap.json` public-key receipt, and starts the Switchframe Supervisor.
   - **Unified GitHub README setup entrypoint (`modules/gantry/setup.mjs`, `aperture gantry setup`, and consuming-harness launchers such as `citadel setup`):** Copy-pasting the short setup snippet from GitHub `README.md` in a normal shell automatically (a) detects an existing `<SyncRoot>/scripts/bootstrap-{windows.ps1|posix.sh}`, verifies its SHA-256 against `bootstrap-manifest.json` and declared suites, and runs an immutable verified copy upon operator approval; (b) fast-paths already-configured hosts directly into reconcile + `aperture maintain`; or (c) runs cold interactive setup—prompting only for minimal required inputs (canonical machine ID, target knowledge/loadout repo, optional suites/sync root/Gateway) and showing a Final Confirmation Summary—using the exact same schema-checked `0600` atomic state helper as the sync-root scripts, then checking/offering `aperture maintain`.
2. **Queued maintenance (`aperture maintain`):** One non-admin local command per machine that presents a single reviewable plan for all queued declarative tasks and Switchframe sequenced gates, prompts for elevation (`UAC` / `sudo`) **at most once**, and drains the entire pending batch to completion.

## Concepts & Components

- **Trusted operator sync root:** Aperture Harness and Switchframe assume the operator has a personal file-sync engine available on each machine (OneDrive on Windows by default, using a dedicated operator-owned folder such as `<OneDrive>/Apps/Aperture`, or an equivalent configured sync folder on macOS and Linux). File sync delivers desired state, maintenance queues, and completion receipts independently of SSH, Gateway, or cloud CLIs, with no custom sync daemon.
- **Per-machine maintenance queue:** Controllers, agents, or the operator enqueue maintenance tasks targeting an individual machine, a role, or the whole fleet. Each task is idempotent: if a machine already satisfies a task's postcondition, it is skipped cleanly without redundant elevation.
- **Non-admin local maintenance tool:** Installed and auto-updated by Switchframe as a capability of **Gantry** (preserving the four-piece host-native substrate cap with no fifth daemon). Any standard user can invoke it directly from a normal terminal without opening an elevated shell first.
- **Single batched elevation worker:** When one or more pending items require operating-system elevation, the non-admin tool binds the approved elevated batch by cryptographic hash and launches **one** elevated worker process for the entire batch, requesting Windows UAC or Linux `sudo` at most once per run.
- **Unified Switchframe gate drain:** Pending [Switchframe sequenced gates](https://github.com/ThomasMichon/aperture-switchframe/blob/main/visions/README.md) (elevated host registrations, disruptive loadout changes, or gated updates) drain inside the exact same maintenance flow and single elevation batch—never requiring a separate command or a second UAC prompt.

## Features

### Two-tier task model: declarative by default, self-bootstrapping when needed
- **Declarative standard tasks (default):** Standard setup and recurring maintenance tasks—such as ensuring system OpenSSH Server is active, syncing administrator authorized keys, initializing a local Administrator-locked Ed25519 admin signing key, ensuring an allowed OCI runtime is installed, reconciling Gateway connector configuration, or regenerating SSH config fragments—are expressed strictly as **declarative data** referencing named, versioned handlers shipped inside Switchframe-verified `aperture-harness` or enrolled consuming-harness slots.
- **Trusted self-bootstrapping and emergency recovery scripts:** Because the operator owns their sync folder, the trusted sync root may also hold full self-bootstrapping or targeted recovery scripts for onboarding a brand-new machine or repairing a machine whose SSH or Gateway connectivity is broken. Every queued script is displayed explicitly in the operator's reviewable plan and hash-bound before execution so the operator always sees what will run before approving elevation.

### Hands-off non-admin convergence; user-driven batched elevation
- **Automatic background drain for safe non-admin work:** Safe, non-elevated, non-disruptive declarative items in a machine's queue converge automatically in the background without interrupting active work. Running the local maintenance command also drains any remaining non-admin items immediately.
- **Accumulation and single-prompt execution for elevated or disruptive work:** Tasks that require UAC/`sudo`, modify system services, or disrupt active sessions never trigger background elevation prompts. They accumulate in order in the machine's queue until the operator sits down at that machine and runs the single local maintenance command, which displays pending work in plain language, runs all non-admin steps first, and executes the entire elevated batch under one UAC/`sudo` approval.

### Closed-loop declarative fleet intent & convergence-driven SSH profiles
- **Knowledge-repo fleet declaration (stateless harness):** Operators declare desired fleet SSH machines, roles (`user`, `admin`), and fleet SSH public keys once in a versioned `fleet.json` file inside their bound private knowledge repository (discovered automatically from Switchframe's bound `loadout.source` mirror or local `~/.aperture/maintenance.json`, never hardcoded in any shared harness repository).
- **Single-writer automatic queue derivation:** During background maintenance, each machine reconciles its own per-machine maintenance queue (`queues/<machineId>/`) from the declared fleet intent—automatically creating or revision-bumping prerequisite tasks (such as loopback-only GitHub Win32-OpenSSH server installation, admin authorized-keys sync, and Gateway connector `adminPort` activation) without manual per-task enqueueing and without cross-host sync conflicts.
- **Automatic peer profile regeneration:** Each machine observes synced completion receipts across the fleet and automatically regenerates its local `~/.ssh/config.d/60-aperture-gw-<namespace>.conf` non-interactively—exposing `.admin` SSH profiles for each peer as soon as that peer's prerequisites converge, with zero manual SSH config distribution.

### Sync-safe, conflict-free queue and receipt topology
- **Single-writer file ownership:** Every queued task is written as an immutable, uniquely identified intent file rather than mutating one shared fleet-wide file from multiple machines. Each target machine writes exclusively to its own receipt and machine-status files. This prevents sync-engine conflict duplicates across concurrent or offline machines.
- **Offline-tolerant visibility:** A machine that sleeps for days or starts with broken SSH picks up every accumulated task as soon as file sync catches up, executes them in one local run, and writes verifiable completion receipts back to the sync folder so controllers and other machines observe convergence automatically.

## Behaviors

- **Zero reusable secrets in the sync folder:** Public keys, non-secret desired machine state, declarative task intents, bootstrap/recovery scripts, and execution receipts may live in the trusted sync folder. Private signing keys, SSH private keys, and reusable bearer tokens must never be written in plaintext to the sync root; private keys stay generated and ACL-locked on each host, while live tokens come from Vault or local credential stores on demand.
- **True idempotency and honest receipts:** Re-running the local maintenance command when nothing is pending exits quickly with zero elevation prompts. A partial failure records the exact failed step and preserves remaining pending tasks for a clean retry without re-executing already-converged steps.
- **Explicit approval and visibility:** A canceled elevation prompt never retries silently and leaves pending elevated tasks intact in the queue. Status commands clearly surface when a machine has pending elevated maintenance waiting for the operator.
- **Cross-release state compatibility:** Queue records, receipts, and machine status files carry explicit `schemaVersion` metadata and follow Aperture's `N-1`/`N+1` unknown-field preservation contract.

## Non-Goals / Boundaries

- **No fifth host daemon:** Maintenance queueing and execution belong inside Gantry and Switchframe—never as a separate always-on host service or custom file-sync daemon.
- **No silent background UAC:** Background automation never pops surprise elevation dialogs or works around OS consent with persistent privileged tasks, stored passwords, or weakened UAC policy.
- **No per-host agent babysitting for fleet rollouts:** Fleet-wide system prerequisites are declared once into per-machine queues and drained by one operator command per host—never by having an agent manually patch machines one by one with repeated approvals.
- **Not a preference-tuning engine:** Maintenance enforces declared functionality, system prerequisites, and tidiness; it does not tune operator preferences or perform unsolicited dependency upgrades.

## See Also

- [Aperture Harness Vision](README.md)
- [Gantry: Multi-Machine & Container Fleet Manager](gantry.md)
- [Aperture Gateway: Named Tunnel Hub, Global State & Dual-Tier SSH](gateway.md)
- [Aperture Switchframe Vision](https://github.com/ThomasMichon/aperture-switchframe/blob/main/visions/README.md)
