/** JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
 * `spec/core/jwks-cache.md`. */

/** One RSA signing key as published in a JWK Set. Only the fields centarisone publishes for an
 * RS256 key are kept here; others are ignored. */
export interface Jwk {
  kid: string;
  kty: string;
  alg?: string;
  /** Base64url (no padding) modulus. */
  n: string;
  /** Base64url (no padding) public exponent. */
  e: string;
}

export interface JwkSet {
  keys: Jwk[];
}

export class UnknownKidError extends Error {
  constructor(public readonly kid: string) {
    super(`no key found for kid ${JSON.stringify(kid)} after refresh`);
    this.name = 'UnknownKidError';
  }
}

function findKid(set: JwkSet, kid: string): Jwk | undefined {
  return set.keys.find((k) => k.kid === kid);
}

function defaultClock(): number {
  return Math.floor(Date.now() / 1000);
}

interface Cached {
  fetchedAtSecs: number;
  set: JwkSet;
  /** `kid`s already confirmed absent from `set` by a lookup against *this* fetched generation —
   * so a repeated lookup of the same persistently-unknown `kid` within the TTL window is a
   * cache hit (a confirmed miss), not a fresh refetch every time. */
  confirmedMissing: Set<string>;
}

/** A JWKS cache in front of a fetcher. `fetchFn` returns the current set from `jwks_uri`; the
 * cache decides *when* to call it. */
export class CachedJwks {
  private cached: Cached | undefined;
  private fetchCountValue = 0;

  constructor(
    private readonly ttlSecs: number,
    private readonly fetchFn: () => Promise<JwkSet>,
    private readonly clock: () => number = defaultClock,
  ) {}

  fetchCount(): number {
    return this.fetchCountValue;
  }

  /** Looks up `kid`. Refreshes from `fetchFn` once when the cache is stale, empty, or this
   * exact `kid` has never been checked against the currently cached set — but a `kid` this
   * cache already confirmed absent from a still-fresh set is a cache hit (a confirmed miss),
   * not another refetch. Throws `UnknownKidError` if `kid` is still missing after that one
   * re-fetch. */
  async find(kid: string): Promise<Jwk> {
    const now = this.clock();

    const fresh = this.tryFresh(now, kid);
    if (fresh !== undefined) {
      if (fresh) return fresh;
      throw new UnknownKidError(kid);
    }

    const set = await this.fetchFn();
    this.fetchCountValue += 1;
    const found = findKid(set, kid);

    const previouslyMissing = this.cached?.confirmedMissing ?? new Set<string>();
    const confirmedMissing = new Set<string>();
    for (const missingKid of previouslyMissing) {
      if (!findKid(set, missingKid)) confirmedMissing.add(missingKid);
    }
    if (!found) confirmedMissing.add(kid);

    this.cached = { fetchedAtSecs: now, set, confirmedMissing };

    if (!found) throw new UnknownKidError(kid);
    return found;
  }

  /** `undefined` means `find` must fetch. Otherwise a cache hit: the `Jwk` itself, or `false`
   * for a `kid` already confirmed missing from the still-fresh cached set. */
  private tryFresh(now: number, kid: string): Jwk | false | undefined {
    const cached = this.cached;
    if (!cached) return undefined;
    if (now >= cached.fetchedAtSecs + this.ttlSecs) return undefined;
    const jwk = findKid(cached.set, kid);
    if (jwk) return jwk;
    if (cached.confirmedMissing.has(kid)) return false;
    return undefined;
  }
}
