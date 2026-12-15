# Aperture Container Manager

Part of the [Aperture Harness vision](README.md).

## Thin host-native wrapper for containerized services

Aperture runs as much of the fleet stack as possible inside rootless OCI containers — both authoritative masters on always-on Linux hosts and federated local peers/workspaces on developer workstations. The **Container Manager** is the minimal host-native module (delivered by Switchframe) that keeps that container layer healthy and up to date:

- **Podman first, zero Docker Desktop conflict:** Prefers rootless **Podman** across Linux (native), Windows (native **Hyper-V** backend preferred for Dev Box stability, with **WSL** supported), and macOS (`applehv`), leaving Windows-mode Docker unencumbered when installed. On non-Linux hosts, engine operations bind explicitly to the selected Podman machine connection (`--connection <machine>`) rather than mutating or assuming the user's global default connection.
- **Repeat-safe, safe-cutover deployment:** Deploying a named service resolves/pulls the replacement image **before** stopping the healthy container, computes a deterministic `configHash` over `(image, resolved image ID, mounts, envFile contents, ports, network, args)`, and supports an optional caller-supplied `dedupeKey`. Re-running `deploy` when the container already runs the exact resolved image and configuration returns `unchanged`; if creating the replacement container fails, the previous container is restored and restarted. Backend inspection errors propagate rather than masquerading as missing containers.
- **Clean boundaries:** Every `podman` subprocess receives an explicit minimal environment (no inherited `SSH_*`, `COPILOT_*`, or persistent config env vars) and validates container names, image refs, mounts, and labels strictly against shell/argument injection.
- **Scoped ownership & bounded disk:** Every managed container and built image carries `aperture.managed=true` and `aperture.service=<name>`. Listing, stopping, removing, and pruning touch **only** Aperture-managed containers and superseded unused `aperture.managed=true` images (retaining active plus recent versions per service, never running unfiltered `image prune --all`) so disk usage stays bounded across version-tagged rollouts without touching unrelated user images.
