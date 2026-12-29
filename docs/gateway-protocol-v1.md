# Aperture Gateway Wire Protocol (`aperture-gw/1`)

## Overview

`aperture-gw/1` multiplexes control messages and raw binary data streams over a single bidirectional transport (RFC 6455 WebSocket binary frames over TLS/HTTP, or length-prefixed frames over a stdio tunnel carrier).

## Frame encoding

Every frame on the wire has a 5-byte big-endian binary header followed by payload bytes:

```text
+--------------------+-----------+-----------------------+
| streamId (uint32BE)| type (u8) | payload (0..N bytes)  |
+--------------------+-----------+-----------------------+
```

| `type` | Name | `streamId` | Payload |
|---|---|---|---|
| `0x01` | `CONTROL` | `0` | UTF-8 JSON object (`{ op, ... }`) |
| `0x02` | `DATA` | `> 0` | Raw binary stream chunk |
| `0x03` | `CLOSE` | `> 0` | Optional UTF-8 JSON `{ code, reason }` |

## Control operations (`type = 0x01`, `streamId = 0`)

### 1. Handshake
- Client → Hub: `{ op: "hello", protocols: ["aperture-gw/1"], machineId, instanceId, auth: { scheme, token?, metadata? } }`
- Hub → Client: `{ op: "hello-ok", protocol: "aperture-gw/1", principal, connectionId, serverTime }` or `{ op: "hello-err", code, message }`

### 2. Provider registration (broadcast)
- Provider → Hub: `{ op: "register", service, role, machineId, generation, capabilities?, metadata? }`
- Hub → Provider: `{ op: "register-ok", registrationId, service, role, generation }`
- Provider → Hub: `{ op: "deregister", registrationId }`

Routing rule: when multiple live providers match `(service, role?, machineId?)`, the Hub selects the highest `generation` (tie-breaking by newest registration). Existing open streams remain pinned to their original provider until closed.

### 3. Discovery
- Client → Hub: `{ op: "discover", reqId, filter?: { service?, role?, machineId? } }`
- Hub → Client: `{ op: "discover-ok", reqId, providers: [{ registrationId, service, role, machineId, generation, capabilities, registeredAt }] }`

### 4. Named stream open & splice
- Consumer → Hub: `{ op: "open", streamId, service, role?, machineId?, grant?, metadata? }`
- Hub allocates a provider-side `providerStreamId`, verifies authorization, and forwards:
  - Hub → Provider: `{ op: "open", streamId: providerStreamId, service, role, consumerPrincipal, consumerMachineId, grant?, metadata? }`
- Provider → Hub: `{ op: "open-ok", streamId: providerStreamId }` or `{ op: "open-err", streamId: providerStreamId, code, message }`
- Hub → Consumer: `{ op: "open-ok", streamId, providerMachineId, providerGeneration }` or `{ op: "open-err", streamId, code, message }`
- Once open, `DATA` (`0x02`) and `CLOSE` (`0x03`) frames flow bidirectionally between consumer `streamId` and provider `providerStreamId`.

### 5. Keepalive
- Either side: `{ op: "ping", ts }` → `{ op: "pong", ts }`

## Compute driver contract

Register service `compute-driver` with the exact driver role configured on the compute profile. Only the Hub opens these streams, and only administrators or principals granted access by the service's provider policy can register. Each intent or instance keeps its creating machine and role. The Hub sends one newline-delimited JSON request per stream; return `{ "ok": true, "result": ... }` or `{ "ok": false, "message": "..." }`.

- Without an explicit driver override, a Tier A `worktree` profile can use the shipped worktree allocator (`venue-allocator.compute-worktree/1`). Set `sourceId` to a Gateway-declared worktree source. The Hub applies the same source authorization as `venues.provision`, binds the source's allocator service and role for later reconciliation, and registers the Venue and worktree before reporting readiness. Pending or active Venue attachments block exclusive compute acquisition, and the exclusive reservation blocks new attachments until release. After restart, an allocator can recover a worktree from its stable Git branch; an unsuccessful lookup is not proof of absence. `allocator.drain` blocks new recovery and provisioning and shares one wait budget between admitted launches and Venue drains. If a launch outlasts the budget, the allocator closes admission on running Venues without waiting and reports that the drain did not complete. A `venue.provision` reply with `code: "allocator-draining"` and `notStarted: true` certifies that setup did not start and can retry with the original key.
- Tier A `podman`, `docker`, and `nerdctl` profiles can use the runtime on the Hub host when no registered driver is available and all applicable engine policies allow it. Preload the image and set `imageDigest`; only if it is absent does the Hub use a pinned `image` value. On Windows and macOS, set `state.policy.podmanConnection` for local Podman. Linux defaults to native Podman when no connection is set. The Hub binds future operations to the creating connection. The local adapter uses an isolated container with no host mounts, no networking, and no automatic image pull or runtime installation. Stop workloads inside the container before release; the local adapter verifies that reported container-local PIDs have exited and never signals a caller-supplied PID. `builtin-worktree` and `builtin-oci-*` are reserved Hub roles.
- If an SQLite file prevents the compute store from opening, full `/healthz` reports compute as unavailable without disabling the rest of the Hub. Repair the compute database and restart the Hub.
- Compute profiles, including provider-specific options, must use Vault binding references instead of inline credentials or credential-bearing URLs. Billable cloud engines require Tier B or C. A create retry uses the original provisioning template and scopes, but the Hub checks the current grant, budget, and capacity before reserving spend.
- During generation overlap, the Hub uses the same provider ordering for capability checks and stream routing. The Hub checks writer ownership before reserving resources, sending provider requests, or committing their results. If ownership changes during a request, the new writer can retry any durable reservation.
- `compute.create`: Deduplicate by `correlationId`, including overlapping requests during a Hub or provider restart. A retry uses the same ID. Reserve the ID before creating resources and return the existing creation or its progress for duplicate requests. A lookup can report absence while the first request is still in flight.
- Gateway and provider-machine OCI engine restrictions apply to registered drivers as well as local fallback drivers. Existing resources keep their creating engine for policy checks. If a create fails before the Hub sends its request, the intent can be retried with the same key; a failure after the write is attempted requires reconciliation.
- `compute.lookup`: Return `{ "exists": false }` for a point-in-time miss. Add `"terminal": true` only after confirming that no matching resource exists and that any prior create for that correlation ID has finished without creating one, or has been cancelled and cannot materialize later. The Hub retains budget and capacity reservations for nonterminal misses and unavailable lookups. Return the provider handle or instance ID for a running resource if the Hub does not already have a handle.
- When a billable create intent or interactive authorization expires, the Hub reports a billing exception if the provider cannot confirm the resource's state or a provider operation remains outstanding. The exception preserves budget, capacity, and any recorded operation until the provider can verify that cleanup is safe.
- The billing expiry gate applies only to Tier B and C. After a Tier A intent's TTL, the Hub can still adopt its healthy running resource without creating a replacement.
- `compute.delete`: Return `deleted: true`, `status: "deleted"`, or `status: "absent"` only when cleanup is complete. The Hub keeps pending or unconfirmed cleanup reserved until a completed delete reply or a lookup confirms terminal absence. Repeated delete calls for the same correlation ID must be safe.
- The Hub records an `operationId` before sending `compute.create` or `compute.resume`. After an interrupted operation, it does not delete stopped or unused compute based on that observation alone. To confirm that an outstanding operation has finished or been cancelled, return `operationsSettled: true` and its `settledOperationId` in the lookup reply. A cancelled operation must not be accepted later, even if its request was delayed. An `awaiting-interactive` reply means the provider paused creation and will do no more work until a continuation. The Hub does not send that continuation after the original intent expires.
- `compute.createSubVenue`: Advertise `compute.subvenue/1` only if the driver implements both creation and teardown. The Hub supplies the reserved `leaseId`, `fenceToken`, `incarnation`, `providerHandle`, `workspacePath`, `scratchDir`, `configDir`, and `assignedPort`, plus repository and Vault binding references. Use `leaseId` to make retries repeat-safe. Return `{ "status": "ready" }` only after the workspace and endpoint are usable. If setup fails permanently or is cancelled, return a successful RPC result with `status: "failed"` or `"cancelled"`, `terminal: true`, and `resourcesReleased: true` only after releasing the endpoint and clearing partial allocations. No earlier request for that lease may complete after this reply. The Hub then frees the port and requires a new key for a replacement; a timeout, error, or incomplete acknowledgement retains the reservation.
- `compute.releaseSubVenue`: Use the lease ID and fence to release only that lease's endpoint and remove its disposable scratch and config directories. When `preserveWorkspace` is true, leave the workspace intact for Thread custody. Return `{ "status": "released" }` once teardown is complete, including when a prior identical request already completed. The Hub reserves the lease's port until this reply.
- A driver that also advertises `compute.subvenue.verified-clean/1` can accept `verifyCleanliness: true` on release. Quiesce access to the workspace and verify that disposal loses no unique work before disposing of it. Return `workspaceClean: true` only after this check succeeds, and replay the same outcome on retries for that lease. If the check fails or is unavailable, preserve the workspace and do not claim it is clean. The Hub keeps Thread custody unless the provider confirms cleanliness.
- `compute.verifyCustody`: Advertise `compute.custody.verify/1` to verify a workspace before exclusive release or custody settlement. The Hub supplies the lease ID, fence token, incarnation, workspace path captured at acquisition, and the custody ID when one exists. Return `workspaceClean: true` only after verifying that no unique work would be lost. Without that reply, an exclusive clean release retains unknown custody. For settlement, the driver may instead verify durable relocation and return `relocated: true` with a `relocationRef`; if the path is unknown, the Hub requires relocation evidence. A caller's custody ID or reason is not evidence. The built-in OCI driver checks the whole writable layer (`/`) and refuses mounted data; the built-in worktree allocator checks the bound workspace for Git changes, including ignored and untracked files, and for commits not retained by another branch.
- For a takeover, the Hub groups prior PIDs by their recorded previous lease and sends `compute.stopPids` with that lease's ID, fence token, and incarnation, not the new lease's. The driver must verify the original attribution before stopping a process. If the Hub cannot identify one prior lease for each PID, it refuses to reuse the instance.
- `compute.stopPids`: For lease release, the Hub supplies the instance handle, `leaseId`, `fenceToken`, `incarnation`, and explicitly reported `pids`. Verify that the processes belong to that lease before stopping them; never stop a reused PID or an unrelated process. An already-stopped lease process is success. Lease owners report processes through `compute.lease.registerProcess` or supply any remaining PIDs and the fence token to `compute.lease.release`. Both reject new PID reports if the bound driver cannot clean up those PIDs.
- `venue.verifyQuiescent`: The Hub checks Venue ownership and requires the running Venue to confirm that no attachment, reconnect, or tool execution remains before granting an exclusive worktree lease. An expired attachment in Gateway state is not evidence that its tools have stopped. Shell tool admission records a durable uncertainty marker in the user's `aperture-harness/venue-shell-activity` state directory, keyed by canonical workspace path. If the state directory is at or inside the workspace, the Venue can still start and run tools, but it writes no marker and cannot verify quiescence for reuse. The built-in SDK does not prove that background descendants have exited, so worktree reuse and custody settlement fail closed after shell activity, even after restart. Use fresh compute when there is no verified process termination. The Hub checks the live runtime before and after Git custody verification and serializes both checks and acquisition with new attachments. A compute-managed Venue cannot attach if its compute store is unavailable; other Venues remain available.

## Admin SSH elevation assertion (`grant`)

```json
{
  "version": 1,
  "kind": "admin-ssh-grant",
  "principal": "operator@example.org",
  "targetMachine": "host-b",
  "scope": "single",
  "issuedAt": "2026-12-11T00:00:00.000Z",
  "expiresAt": "2026-12-11T00:05:00.000Z",
  "nonce": "hex-random-16-bytes"
}
```

Signed over canonical sorted-key JSON with Ed25519; transmitted as `{ payload, signatureB64, keyId }`. Single-use grants (`scope: "single"`) are recorded by `nonce` until expiry to prevent replay; session grants (`scope: "session"`) remain valid for their bounded window (capped by target policy, default max 60 minutes).
