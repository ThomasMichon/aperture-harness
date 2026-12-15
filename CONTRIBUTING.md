# Contributing to Aperture Harness

## Branch model

- **`dev`** is the default integration branch for all pull requests.
- **`main`** holds promoted, verified Switchframe `suite-v1` release footprints. Do not push unpromoted changes directly to `main`.

## Validation before opening a pull request

```bash
node tools/hygiene-lint.mjs
node tools/test-gateway.mjs
node tools/test-ssh-and-broker.mjs
```

## Public repository hygiene

Keep all code, documentation, tests, and fixtures organization-neutral and portable:
- No hardcoded local user paths, machine names, credentials, tokens, or private infrastructure references.
- Use RFC 5737 (`192.0.2.0/24`) and `example.org` / `example.invalid` placeholders in tests and examples.
