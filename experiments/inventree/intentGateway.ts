/** Explicit, shared SDK shim. The authenticated execution bridge owns keys. */
export type GatewayIntent = 'COMMAND_EXECUTION' | 'ASSET_TRANSFER';

export function gatewayHeaders(intent?: GatewayIntent) {
  return intent ? { 'X-Intent-Declaration': intent } : {};
}

export function stockIntent(endpoint: string): GatewayIntent | undefined {
  if (endpoint.endsWith('stock/transfer/')) return 'ASSET_TRANSFER';
  if (['add', 'remove', 'count'].some((op) => endpoint.endsWith(`stock/${op}/`))) {
    return 'COMMAND_EXECUTION';
  }
  return undefined;
}
