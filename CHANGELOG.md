# Changelog

## Unreleased developer preview

- One relay: merged the work Marginalia's copy gained after the extraction (Oct 25 to 26,
  through Marginalia `213a87fb`): Taupe's gateway at `/taupe`, Taupe Tunnel's App Store
  entitlement check with App Store Server Notifications, wake-ups under each app's own
  topic with scoped key pairs, and a hosted agent that stays quiet without an AI binding.
  APNs topics are operator settings (`APNS_TOPICS`, `APNS_SCOPED_TOPICS`), not built in.
  Pages for libraries other than Taupe's keep the neutral wording.
- Named the project Ligature; the Worker package is `@luff-llc/ligature` (unpublished). Wire and cryptographic identifiers are unchanged.
- Added the door, an off-by-default pass-through MCP address at `/door/mcp` for staging.
- Extracted the existing relay and Node bridge into a clean standalone history.
- Added configurable origin, sample-only deployment, package exports/types and
  external tarball checks.
- Fixed concurrent approval/selector handling and slow forwarded-body deadlines.
- Documented trust, device availability, policy boundaries and acceptance gaps.
- MIT approved by owner. No npm release or hosted deployment performed.
