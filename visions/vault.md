# Aperture Vault: Thin Host Auth Relay

Part of the [Aperture Harness vision](README.md).

## Minimal bridge between user-space credentials and containerized satellites

Vault is the fourth and final piece of the host-native substrate. Its sole job is to bridge user-space credentials on an operator's workstation (OS keychain, Git Credential Manager, KeePassXC, or consuming-harness identity brokers) into Gateway connectors and containerized satellites **on demand**, without ever copying reusable secrets into containers, images, environment variables, or config repositories.

## Core invariants

- **Thin host relay, containerized clients:** The host-native Vault relay runs as a minimal zero-dependency service exposed only over a per-user local Named Pipe (Windows) or `0600` Unix domain socket (macOS/Linux), optionally registering as a scoped provider on Aperture Gateway. Authenticated MCP proxies and secret-consuming tools run inside containers as Vault clients.
- **Scope-bound credentials (short-lived by default, explicit `allowReusable` opt-in):** Vault brokers narrowly scoped, short-lived tokens, signatures, or URL-bound HTTP authorization headers for the exact requested target and audience. When an upstream credential cannot be rotated automatically (such as a non-expiring personal OAuth/API token), operators may explicitly set `allowReusable: true` on that specific binding while retaining target-host/machine ACLs and bounded in-memory relay caching (`maxTtlSec`). Raw master keys, refresh tokens, and vault passphrases never travel over logs, manifests, or config repos.
- **On-demand & resilient startup:** Services never block startup when Vault is locked or an identity token is expired. Each connection or request pulls fresh credentials on demand; when user interaction or sign-in is required, Vault returns a structured, actionable refusal naming the exact provider and next step rather than falling back silently to another account.
- **Pluggable auth providers:** Public `aperture-harness` ships generic OS-keychain, KeePassXC, and command/token-file providers. Consuming harnesses plug in organization-specific identity brokers (such as corporate SSO/WAM) through Switchframe's external provider discovery without leaking org-specific assumptions upstream.
- **Guard real harm only:** Enforce explicit audience/URL binding, per-user ACLs, and zero secret logging; never silently switch accounts or broaden scope on failure.
