# Upstream MCP providers

Fabric can admit an explicitly configured local stdio MCP server without
creating an Assistant-owned tool registry. Each provider is started directly
from an absolute executable path; no shell is involved. Fabric discovers its
tools, seals their descriptors into a signed local lease, and retains policy,
approval, audit, cancellation, idempotency, and route ownership.

Start from one of the opt-in examples in `config/providers/`. Copy it outside
the repository, replace the executable placeholder, restrict the file to its
owner (`chmod 600` on Unix), and pass it to the daemon:

```bash
fabric daemon --upstream-config /absolute/path/provider.json
```

Secret values are never written to the provider config. `envSecretRefs` maps a
child environment-variable name to an OS credential-store reference. Providers inherit a limited set of platform paths, locale and temporary-directory settings. Credentials must be explicitly mapped for each provider. Only run trusted executables. Provider
process stderr is suppressed by default so an upstream cannot accidentally
echo credentials into Assistant logs.

Store a secret without putting it in process arguments:

```bash
printf '%s' "$BRAVE_API_KEY" | fabric secrets set brave.api-key
```

## Presets

- Brave Search uses the official `@brave/brave-search-mcp-server` in stdio mode
  and resolves `BRAVE_API_KEY` from `brave.api-key`.
- Open Computer Use invokes `open-computer-use mcp`. On macOS, the provider
  must complete Accessibility and Screen Recording onboarding before it can
  become healthy.
- Open Browser Use invokes `obu mcp`. Its Chrome extension/native-host setup
  remains an explicit user action.

These files are inactive examples. Fabric never downloads or executes a
provider until the user installs it and supplies its owner-only config.

Risk is conservative when MCP annotations are incomplete: read-only tools may
be classified read-only, explicitly destructive tools are high risk, and all
other discovered tools are medium risk. The default policy keeps risky actions
at `ask` or `deny`.

## Hermes delegation routes

Hermes-to-Hermes delegation is configured separately because it is not a
generic upstream MCP child. Copy
`config/providers/hermes-delegation.example.json` outside the repository,
replace both exact harness identities, set it owner-only, and store the
destination Hermes API key by reference:

```bash
printf '%s' "$HERMES_API_KEY" | fabric secrets set fabric.hermes.desktop-b.api-key
fabric daemon --hermes-delegate-config /absolute/path/hermes-delegation.json
```

The Hermes API must bind to loopback. Cross-device carriage is provided by the
destination device's signed Fabric lease over `fabric.capability.v1`; putting a
remote hostname in this config is rejected.
