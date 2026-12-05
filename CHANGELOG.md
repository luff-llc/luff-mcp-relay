# Changelog

## Unreleased developer preview

- Added `ligature-device`, a device-side adapter that serves a local stdio MCP server through the relay.
- `marginalia-connect` gained a passthrough mode for devices that serve another MCP server's tools, and reports a device refusal as a JSON-RPC error.
- Named the project Ligature; the Worker package is `@luff-llc/ligature` (unpublished). Wire and cryptographic identifiers are unchanged.
- Added the door, an off-by-default pass-through MCP address at `/door/mcp` for staging.
- Extracted the existing relay and Node bridge into a clean standalone history.
- Added configurable origin, sample-only deployment, package exports/types and
  external tarball checks.
- Fixed concurrent approval/selector handling and slow forwarded-body deadlines.
- Documented trust, device availability, policy boundaries and acceptance gaps.
- MIT approved by owner. No npm release or hosted deployment performed.
