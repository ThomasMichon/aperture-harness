# Aperture Container Manager

Part of the [Aperture Harness vision](README.md).

## Thin host-native wrapper for containerized services

Aperture runs as much of the fleet stack as possible inside rootless OCI containers — both authoritative masters on always-on Linux hosts and federated local peers/workspaces on developer workstations. The **Container Manager** is the minimal host-native module (delivered by Switchframe) that keeps that container layer healthy and up to date:

- **Podman first, zero Docker Desktop conflict:** Prefers rootless **Podman** across Linux (native), Windows (native **Hyper-V** backend preferred for Dev Box stability, with **WSL** supported), and macOS, leaving Windows-mode Docker unencumbered when installed.
- **Repeat-safe, declarative deployment:** Deploying a named service computes a deterministic `configHash` over `(image, mounts, envFile, ports, network, args)` and supports an optional caller-supplied `dedupeKey`. Re-running `deploy` when the container is already running the desired image and configuration returns `unchanged` instead of interrupting a healthy service.
- **Clean boundaries:** Every `podman` subprocess receives an explicit minimal environment (no inherited `SSH_*`, `COPILOT_*`, or persistent config env vars) and validates container names, image refs, mounts, and labels strictly against shell/argument injection.
- **Scoped ownership & bounded disk:** Every managed container carries `aperture.managed=true` and `aperture.service=<name>`. Listing, stopping, removing, and pruning touch **only** Aperture-managed containers and unused dangling images so disk usage never grows unboundedly over repeated image redeployments.
