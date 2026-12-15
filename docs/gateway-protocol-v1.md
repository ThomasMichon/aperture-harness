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
