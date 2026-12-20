# Fabric architecture

## Ownership

Fabric and an agent harness are separate products.

- Fabric owns capability descriptors, provider leases, catalog revisions, routing scores, policy, call idempotency, approval proofs, artifact proposals, audit records, durable outbox state, action-bound ACKs, and MCP projection.
- OpenRTC owns authentication, presence transport, connection settlement, physical transport selection, retry, reconnection, and protected logical stream carriage.
- A harness such as Hermes or Codex owns its model loop, sessions, memory, permissions UX, and conversation state. It sees Fabric only as MCP and Agent Skills.
- A product UI may project Fabric and harness events, but does not become a second lifecycle owner.

## Crates

| Crate | Responsibility |
| --- | --- |
| `fabric-protocol` | Versioned wire types, descriptor digests, JSON Schema, generated TypeScript bindings. |
| `fabric-core` | SQLite catalog, policy, routing, proposals, validation, signing identity, approvals, audit, idempotency, outbox. |
| `fabric-openrtc` | OpenRTC provider/consumer carriage, runtime fencing, Fabric frames, cancellation, result ACKs. |
| `fabric-mcp` | Stable progressive MCP tools/resources and optional direct projection. |
| `fabric-upstream-mcp` | No-shell configured MCP child providers, secret-reference injection, descriptor sealing, call proxying, and cancellation. |
| `fabric-hermes` | Exact-target, non-recursive `agent.delegate` provider over Hermes' authenticated loopback Runs API. |
| `fabric-cli` | Daemon, stdio/HTTP MCP hosts, inspection, diagnostics, and human-only decisions. |

## Discovery flow

1. A provider signs a `ProviderLease` containing sealed descriptors and a per-launch runtime instance ID.
2. Fabric announces the lease over already-managed OpenRTC peers. It does not dial or repair connections itself.
3. Consumers verify the trusted provider key, descriptor digests, lease expiry, and monotonic per-instance revision before committing a new catalog revision.
4. MCP clients use `fabric_search_tools`, then `fabric_get_tool`, then `fabric_call_tool` with the exact descriptor digest.
5. Policy evaluates only current compatible leases and deterministically selects one route.

## Delivery flow

Calls carry a request ID, idempotency key, deadline, exact route generation,
caller identity, and optional exact-digest approval proof. Approval subjects
bind the protocol, tool and descriptor digests, input, selected route
generation, idempotency key, and caller. They deliberately exclude the
short-lived request ID, deadline, and proof envelope so an MCP client can retry
the same denied semantic call with a human-issued proof. A denial reports the
exact selected-route subject digest; approval issuance remains unavailable to
models.

The provider returns a typed `ToolResult`; the consumer validates the request
ID and sends an ACK bound to the result digest, action, runtime instance, and
lease revision. Retries preserve the original idempotency key.

## Artifact flow

`propose -> stage -> validate -> sandbox test -> permission diff -> human approve -> sign -> activate -> catalog revision`

Only proposal and report inspection are model-callable. Human-facing hosts perform approval and activation.

## Provider isolation

Configured upstream MCP, and remote OpenRTC providers compose
behind one route-aware executor. Every remote incoming stream is opened through
OpenRTC's public protected-inbound boundary before Fabric framing is parsed and
must carry the exact `fabric.capability.v1` channel envelope. Plaintext,
wrong-channel, malformed, oversized, tampered, or stale-generation traffic is
rejected.

Standalone Fabric keeps an owner token in the OS credential store. A managed
desktop sidecar can use an owner-only native file store instead. Harnesses
connect through an authenticated loopback stdio proxy; the HTTP MCP and
human-only approval endpoint also require the owner bearer token. Approval
issuance is not projected as an MCP tool.

## Hermes-to-Hermes delegation

`fabric-hermes` projects one high-risk `agent.delegate` descriptor for each
owner-configured source/target harness pair. It probes Hermes' documented Runs
capabilities, submits one bounded child run, polls its terminal status, maps
Fabric cancellation to Hermes stop, and returns a bounded parent/child summary.
The route refuses implicit targets, same-profile delegation, recursive depth,
non-loopback Hermes APIs, missing secret references, and oversized prompts or
results.

The normal Fabric service still owns the signed lease, route, policy,
human-issued approval, idempotency, audit, cancellation, and OpenRTC carriage.
Hermes owns the child agent loop and tools. Assistant may render the normalized
result but is never the executor.

Child status crosses the same protected stream as ephemeral `progress` frames.
The provider drains already-buffered progress before writing the terminal
result; the result still requires the original action-bound ACK. MCP clients
receive standard progress notifications plus a namespaced structured metadata
copy, so presentation does not become a second execution protocol.
