# Fabric

Fabric is a standalone, cross-platform capability discovery, routing, policy, audit, skills, creation-proposal, and MCP service for agent systems. It is independent of any LLM harness and uses OpenRTC only as an authenticated presence and protected stream carrier for remote providers.

## Products

- `fabric` — native Rust daemon and CLI.
- `@openrtc/fabric` — generated protocol types and browser/Node MCP clients.
- `plugins/fabric` — Codex plugin bundle with stdio MCP configuration and a portable discovery skill.

## CLI

```text
fabric daemon
fabric mcp --transport stdio
fabric serve --bind 127.0.0.1:7337
fabric inspect --json
fabric providers list
fabric tools list
fabric skills list
fabric secrets set <reference> # reads the value from stdin
fabric proposals list|show|approve|reject|activate
fabric doctor
```

HTTP remains loopback-only unless a future authenticated public deployment supplies the required OAuth boundary. Host and `Origin` validation are enforced by the MCP transport. Local agent hosts should prefer stdio.

Persistent daemons expose an owner-authenticated loopback MCP proxy for stable
harness stdio shims. Opt-in stdio providers and the Brave Search, Open Browser
Use, and Open Computer Use presets are documented in
[Upstream MCP providers](docs/upstream-mcp-providers.md).
Exact-target Hermes-to-Hermes child runs use the separately configured
`fabric-hermes` provider and remain high-risk Fabric calls rather than
Assistant management commands.

Remote Fabric uses the same published OpenRTC application identity as its
owning Assistant host. Configure `FABRIC_OPENRTC_API_KEY`,
`FABRIC_OPENRTC_DEVICE_ID`, `FABRIC_OPENRTC_DEVICE_NAME`, and
`FABRIC_OPENRTC_ASSERTION_REF` together. An optional
`FABRIC_OPENRTC_ASSERTION_PROVIDER_ID` selects the registered assertion
provider. Device-key and 30-day certificate references default to app- and
device-scoped keyring entries and may be overridden with
`FABRIC_OPENRTC_DEVICE_KEY_REF` and
`FABRIC_OPENRTC_DEVICE_CERTIFICATE_REF`. Assertions, device keys, and
certificates resolve only through the native credential store; none are
accepted through WebView storage. Public production endpoints and the app tag
derive from the public API key. Partial configuration fails closed.

## Development

Install rustup, Node.js 22.13+ and pnpm 11.7.0. On Linux install pkg-config and libdbus-1-dev. Unit tests require no private checkout or cloud account. Use local stdio unless you have provisioned your own remote application identity.


```bash
pnpm install --frozen-lockfile
pnpm generate
pnpm check
pnpm test
cargo run -p fabric-cli -- doctor --json
```

`pnpm generate` writes JSON Schema 2020-12 documents to `schemas/`. Running the protocol tests exports the matching TypeScript declarations into `packages/client/src/generated/`.

## Security properties

- Private credentials use the OS store or a managed native directory. Treat the catalog and audit data as sensitive.
- Provider leases and descriptors are signed, revisioned, expiring, and runtime-instance fenced.
- Routes fail closed on stale leases, mismatched descriptor digests, policy denial, or invalid generations.
- Approval proofs are signed, short-lived, one-use, and bound to an exact call digest and action.
- Model-callable MCP tools may propose artifacts, but cannot approve or activate them.
- Generated code is never evaluated inside the daemon. Code-backed providers are restricted to the WASI component validation/runtime lane before activation.

See [Architecture](docs/architecture.md), [Protocol](docs/protocol.md), and [Security](docs/security.md).

## Avatar integration

Build with **cargo build --release --locked -p fabric-cli**. From an Avatar checkout, run **node scripts/bootstrap-fabric-sidecar.mjs --fabric-root=/absolute/path/to/fabric**. Avatar verifies and copies the executable into its native build inputs. Do not commit binaries.

## License

Fabric source is licensed under [Apache-2.0](LICENSE). Dependencies retain their own terms. Read [third-party notices](THIRD_PARTY_NOTICES.md) before distributing binaries. See [contributing](CONTRIBUTING.md) and [private reporting](SECURITY.md).
