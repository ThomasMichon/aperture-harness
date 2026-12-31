# Aperture command index

Start with `<command> --help` for the installed version's command list. Use the read-only commands first when diagnosing a failure.

| Command | Start here | Design reference |
| --- | --- | --- |
| `aperture` | `aperture maintain status` shows queued and failed host maintenance. | [Maintenance](https://github.com/ThomasMichon/aperture-harness/blob/dev/visions/maintenance.md) |
| `gantry` | `gantry status` describes the local runtime; `gantry machines` lists machines; `gantry maintain promotion-check` reads the fleet release verdict. | [Gantry](https://github.com/ThomasMichon/aperture-harness/blob/dev/visions/gantry.md) |
| `gateway` | `gateway status` checks the connector; `gateway discover` lists peers; the hub serves `/healthz`. | [Gateway](https://github.com/ThomasMichon/aperture-harness/blob/dev/visions/gateway.md) |
| `vault` | `vault status` checks the relay without requesting a token. | [Vault](https://github.com/ThomasMichon/aperture-harness/blob/dev/visions/vault.md) |
| `switchframe` | `switchframe status --json` shows installed slots and peer readiness. `check` and `rollback` can change the active slot. | [Telemetry and release health](https://github.com/ThomasMichon/aperture-harness/blob/dev/visions/telemetry.md) |

See [visions/README.md](https://github.com/ThomasMichon/aperture-harness/blob/dev/visions/README.md) for the suite boundaries and release tracks.
