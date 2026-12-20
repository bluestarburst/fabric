# Fabric security contract

## Trust boundaries

- Provider-supplied risk and MCP annotations are untrusted hints. Host policy is authoritative.
- Provider public keys must be explicitly trusted before their leases are accepted.
- Secret values are resolved from the OS credential store and never persisted in SQLite, WebView storage, command arguments, or `VITE_*` variables.
- A bundled consumer may set `FABRIC_SIGNING_KEY_REF` to an app-owned Keychain
  account. Fabric reads its existing `signing-key-v1` once, validates and copies
  the same key into that account, then uses the app-owned item on later starts.
  The signing identity and catalog signatures remain unchanged. The value is a
  credential reference, never the key material.
- The owner daemon and its MCP proxy may set `FABRIC_DAEMON_TOKEN_SERVICE` to
  the same app-owned Keychain service. A new daemon creates its own token
  without opening the legacy `fabric` item. Proxies read only that app-owned
  token and fail if it is absent; each proxy session must not prompt for the
  legacy token. Proxy launches never load the signing key.
  Read-only CLI commands do not read the signing key either.
- A desktop application managing Fabric as a sidecar may instead set
  `FABRIC_MANAGED_SECRET_DIR` to an absolute, private native app-data directory.
  In that mode the daemon signing identity and owner token use separate 0600
  files beneath a 0700 directory. The proxy reads only the owner-token file;
  it does not open Keychain on each session. The managed application should
  also set an app-specific `FABRIC_DATABASE` so its new signing identity does
  not reinterpret a standalone Fabric catalog. Existing standalone Keychain
  items are left untouched. Explicit provider API secrets still use the OS
  credential store. This file mode is supported on Unix hosts only.
- Stale leases, invalid signatures, non-monotonic revisions, schema digest changes, malformed routes, and reused approvals fail closed.

## Local MCP

Stdio is the preferred local transport. It writes protocol messages only to stdout; diagnostics go to stderr. Streamable HTTP binds to loopback, validates `Host`, validates configured browser origins, supports MCP sessions/SSE, and refuses non-loopback binds until a complete OAuth 2.1 deployment boundary is configured.

## Artifact proposals

Proposal generation never executes install or bootstrap commands. Validation rejects path traversal, suspicious shell composition, likely secrets, oversized manifests, and declared-versus-observed permission mismatches. Skills containing scripts and code-backed providers require the executable sandbox lane.

The daemon never loads generated native libraries or evaluates generated JavaScript or Python. WASI components receive no ambient filesystem, network, environment, clock, random, or subprocess capabilities; each future capability grant must be explicit and visible in the permission diff.

## Audit and replay resistance

Audit records form a digest chain. Idempotency results are keyed by caller and idempotency key and reject different-input reuse. Approval proof IDs are stored on first use and cannot be replayed. ACKs bind the action, message, request, payload digest, provider, runtime instance, and lease revision where applicable.

Approval subject digests exclude only the operational request ID, deadline, and
proof envelope. They retain the exact tool descriptor, input, selected provider
generation, idempotency key, and caller. This avoids a circular proof digest
and permits a denied MCP call to be retried after an out-of-band human
approval, while route-generation or input changes still invalidate the proof.

## Hermes delegation

Hermes delegation configs must be owner-only files and contain only secret
references. Tokens are resolved from the OS credential store and sent solely
to an authenticated loopback Hermes API. Each descriptor is sealed to one
different target harness, requires `delegationDepth = 0`, is classified high
risk, and remains subject to Fabric approval and audit. A status error,
deadline, or cancellation clears the in-flight route and attempts to stop the
child run; it never falls back to a remote HTTP endpoint or an implicit target.

Remote Fabric production startup requires a registered consumer assertion,
an app-scoped public API key, and proof from its persistent installation key.
OpenRTC binds the resulting renewable device certificate to that key and uses
short-lived avenue grants for gateway admission. Routine grant renewal does not
require a native-trust or attestation token. All values are atomic: a partial
OpenRTC tuple is rejected. Assertions, installation keys, and certificates are
read by secret reference and never accepted from WebView storage. Progress
frames carry only provider-normalized status; the final result remains
protected by its exact digest and action-bound ACK.

## Native presentation caller

An embedding host may set FABRIC_MCP_CALLER_PUBLIC_KEY to a fresh Ed25519 verification key for each daemon launch. Send the short-lived signed caller proof only in the app.openrtc.fabric/caller.v1 metadata field on fabric_call_tool. Fabric checks the audience, argument object, tool, lifetime and one-use nonce. A proof is valid for at most 30 seconds. Reissue a proof on retries and retain the original idempotency key.

Only the locally configured avatar-native-presentation provider receives verified caller metadata. The full identity is scoped to the current request. The catalog uses a digest for caller separation. Never record proofs or identity payloads in logs. The host still owns authorization and approval decisions.
