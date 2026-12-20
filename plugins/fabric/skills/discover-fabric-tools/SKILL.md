---
name: discover-fabric-tools
description: Discover, inspect, and safely invoke local or remote capabilities through the Fabric MCP tools. Use when a task may benefit from a capability not already visible, when choosing among providers or devices, when exact provenance and risk must be checked before execution, or when proposing a portable skill, MCP connection, declarative provider, or WASI provider for human review.
---

# Discover Fabric Tools

Use progressive discovery so the model sees only the schemas needed for the current task.

## Workflow

1. Call `fabric_search_tools` with a short capability-oriented query. Paginate only when the first page is insufficient.
2. Call `fabric_get_tool` for the best candidate. Check its stable ID, exact descriptor digest, provenance, platform requirements, risk, permissions, and host-authoritative annotations.
3. Explain meaningful side effects or provider choices before a consequential call.
4. Call `fabric_call_tool` with the exact descriptor digest and a task-specific idempotency key. Supply an explicit provider route only when the user chose a device or provider.
5. If Fabric reports `approval_required`, stop. Approval is deliberately out-of-band and must come from the human-facing host.
6. Treat stale leases, generation mismatches, digest mismatches, policy denials, and expired approvals as closed failures. Search and inspect again instead of weakening the request.

## Artifact proposals

Use `fabric_propose_artifact` only to stage a reviewable proposal. Never claim that proposing installed or activated anything. Then use `fabric_get_proposal` to report validation findings and permission differences.

Do not place secrets, bootstrap commands, shell composition, native libraries, or ambient permissions in a proposal. Prefer Agent Skills for workflows, declarative providers for fixed commands, MCP connections for existing servers, and WASI providers only when executable logic is necessary.

## Result handling

Prefer `structuredContent` for programmatic decisions and retain the returned audit reference. Respect retry classification: retry only when Fabric says the operation is safe, and preserve the original idempotency key across a retry.
