/** Public Node.js API for serving a stdio MCP server as a Ligature device. */
export { DeviceState, relayOrigin } from './src/state.mjs';
export { PROTOCOL_VERSION, StdioUpstream, UpstreamError } from './src/upstream.mjs';
export { DeviceGateway, ReplayGuard, leaveDecision } from './src/gateway.mjs';
export { RelayConnection } from './src/connection.mjs';
export { createHomeManifest, HomeMembers } from './src/home.mjs';
