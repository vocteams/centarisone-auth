/** Parsing a centarisone OIDC discovery document. Contract: `spec/core/discovery.md`. */

/** The fields a client needs out of `/.well-known/openid-configuration`. Unknown fields in the
 * source document are ignored (forward compatible). */
export interface Discovery {
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  /** Never hardcoded by a caller — always read from here, since centarisone may move it. */
  jwksUri: string;
}

export class DiscoveryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DiscoveryError';
  }
}

const REQUIRED_FIELDS = [
  ['issuer', 'issuer'],
  ['authorization_endpoint', 'authorizationEndpoint'],
  ['token_endpoint', 'tokenEndpoint'],
  ['jwks_uri', 'jwksUri'],
] as const;

/** Parses a discovery document. Throws `DiscoveryError` when the document is not a JSON
 * object, or any of the four required fields is missing or not a string — this never falls
 * back to a guessed URL. */
export function parseDiscovery(document: unknown): Discovery {
  if (typeof document !== 'object' || document === null || Array.isArray(document)) {
    throw new DiscoveryError('discovery document must be a JSON object');
  }
  const raw = document as Record<string, unknown>;
  const result: Record<string, string> = {};
  for (const [wireField, key] of REQUIRED_FIELDS) {
    const value = raw[wireField];
    if (typeof value !== 'string') {
      throw new DiscoveryError(`discovery document missing required field: ${wireField}`);
    }
    result[key] = value;
  }
  return result as unknown as Discovery;
}
