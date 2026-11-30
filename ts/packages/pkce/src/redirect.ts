/** Loopback redirect URI matching, mirroring centarisone's own server-side rule so this client
 * never builds a request centarisone would then reject. Contract:
 * `spec/pkce/redirect-uri.md`. */

function stripBrackets(hostname: string): string {
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

function isLoopbackIpLiteral(hostname: string): boolean {
  const host = stripBrackets(hostname);
  if (host === '::1') return true;
  // Ipv4Addr::is_loopback covers the whole 127.0.0.0/8 block, not just 127.0.0.1.
  return /^127\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(host);
}

/** The URI with its port stripped, only when it is `http` to a literal loopback IP with no
 * fragment — the normal form two such URIs are compared in. `undefined` for anything else
 * (wrong scheme, non-loopback host, a fragment, or an unparseable URI). */
function withoutPort(uri: string): string | undefined {
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    return undefined;
  }
  if (u.protocol !== 'http:') return undefined;
  if (!isLoopbackIpLiteral(u.hostname)) return undefined;
  if (u.hash) return undefined;
  u.port = '';
  return u.toString();
}

/** `requested` is allowed against `registered` for a public client: identical, or both `http`
 * to the same loopback IP literal differing only in port. The literal hostname `localhost`
 * gets no such exception (RFC 8252 §8.3). */
export function allowsRedirect(registered: string, requested: string): boolean {
  if (registered === requested) return true;
  const a = withoutPort(registered);
  const b = withoutPort(requested);
  return a !== undefined && a === b;
}

/** `true` if `uri`'s host is the literal hostname `localhost` — may not resolve to loopback
 * (RFC 8252 §8.3). */
export function isLiteralLocalhost(uri: string): boolean {
  try {
    return new URL(uri).hostname.toLowerCase() === 'localhost';
  } catch {
    return false;
  }
}

/** `true` only for a redirect URI this package's own authorize request may legitimately build:
 * `http` to the literal loopback IP (`127.0.0.1` or `::1`), any port, no fragment. **Not**
 * satisfied by the hostname `localhost` (use `isLiteralLocalhost` to explain that specific
 * rejection) and **not** satisfied by any non-loopback host, including a fully remote one. */
export function isLoopbackHttpUri(uri: string): boolean {
  return withoutPort(uri) !== undefined;
}
