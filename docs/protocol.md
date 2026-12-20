# Fabric protocol

`fabric-protocol` is the source of truth. `cargo run -p fabric-protocol --bin generate` emits JSON Schema 2020-12 contracts; protocol tests emit TypeScript bindings.

## Versioning and compatibility

- Every top-level message carries `protocolVersion`.
- Deserializers reject unknown fields on security-sensitive messages.
- A `ToolDescriptor` digest is BLAKE3 over canonical JSON with its digest field cleared.
- Calls name the exact descriptor digest they were authorized against.
- Provider identity and runtime instance identity are distinct. Multiple launches may coexist until their leases expire; calls route to one exact instance and revision.

## MCP projection

The stable default surface is:

- `fabric_search_tools`
- `fabric_get_tool`
- `fabric_call_tool`
- `fabric_propose_artifact`
- `fabric_get_proposal`

Catalog and proposal reports are MCP resources. An optional direct projection is restricted to an explicit allowlist and emits `notifications/tools/list_changed` on catalog revisions. Pagination is bounded to 100 entries per page.

## OpenRTC frames

OpenRTC bidirectional application streams use an 8-byte header (`FAB1` plus a big-endian length) followed by a bounded JSON frame. Frame types are lease, call, result, cancel, ACK, and typed error. The 16 MiB ceiling is checked before allocation.

Fabric does not reinterpret OpenRTC connection or route generations. Its lease revision and runtime instance fence only Fabric application state.
