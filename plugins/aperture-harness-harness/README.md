# aperture-harness-harness

This guidance-only plugin helps Copilot diagnose an Aperture Harness installation and check whether a source change reached your machine. It adds two skills and one standing rule. It does not install Aperture, start services, or run hooks.

## Use the local marketplace

Promotion builds the catalog under `plugins/.claude-plugin/marketplace.json`, sets both plugin manifests to the suite release version, and includes the plugin files in Switchframe's integrity manifest. The development branch carries the plugin source with a placeholder version, not the generated catalog.

Use `switchframe status --json` to find `suites["aperture-harness"].installed.slotDir`. Register that slot's `plugins` directory with Copilot, then install the plugin:

```text
copilot plugin marketplace add "<slotDir>/plugins"
copilot plugin install aperture-harness-harness@aperture-harness
```

Copilot loads the local plugin from that path. After a slot change, remove the old marketplace registration and repeat the commands with the new slot path; Switchframe can retire the old slot. Do not edit a slot to update the plugin. To try the source without installing it, use `copilot --plugin-dir ./plugins/aperture-harness-harness` from the source checkout.

## Diagnose first, repair only with authorization

Use `diagnosing-aperture-harness` for runtime or slot failures and `checking-aperture-release` for release and rollout status. The [command index](references/command-index.md) points to the owning tools.

Diagnosis does not authorize repair, issue filing, or source changes. Use the supported Switchframe or Gantry operation only for approved repair. For assigned source work, use a separate checkout and follow the [contribution guide](https://github.com/ThomasMichon/aperture-harness/blob/dev/CONTRIBUTING.md).
