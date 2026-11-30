/** A thin client for `POST /api/v1/authz/check`. Contract: `spec/verify/authz-check.md`. */

/** `reason` the response gives for an allow/deny decision. */
export type Reason = 'role' | 'policy' | 'denied_by_policy' | 'no_grant';

export interface Decision {
  allowed: boolean;
  reason: Reason;
  /** The role key or policy name, when `reason` is `role` or `policy`. */
  by?: string;
}

export type CheckErrorReason = 'unauthorized' | 'forbidden' | 'unexpected';

export class CheckError extends Error {
  constructor(
    public readonly reason: CheckErrorReason,
    message: string,
  ) {
    super(message);
    this.name = 'CheckError';
  }
}

/** Resource attributes a product passes through untouched; `authz/check` interprets them. */
export interface Resource {
  type: string;
  id: string;
  attributes?: unknown;
}

interface DataEnvelope {
  allowed: boolean;
  reason: Reason;
  by?: string;
}

interface ResponseEnvelope {
  data?: DataEnvelope | null;
}

/** Decodes the raw HTTP status/body from `POST /api/v1/authz/check` into a `Decision`, or
 * throws `CheckError` for anything that isn't one — 200 is always a decision, never a rejection;
 * everything else is always a rejection of the call itself, never a `Decision`. */
export function decodeAuthzResponse(status: number, body: string): Decision {
  if (status === 401) {
    throw new CheckError('unauthorized', 'the access token is invalid or expired');
  }
  if (status === 403) {
    throw new CheckError('forbidden', 'no organization selected, or access to it has ended');
  }
  if (status === 200) {
    let envelope: ResponseEnvelope;
    try {
      envelope = JSON.parse(body) as ResponseEnvelope;
    } catch (err) {
      throw new CheckError('unexpected', `envelope did not parse: ${(err as Error).message}`);
    }
    if (!envelope.data) {
      throw new CheckError('unexpected', 'envelope data was null');
    }
    const result: Decision = { allowed: envelope.data.allowed, reason: envelope.data.reason };
    if (envelope.data.by !== undefined) result.by = envelope.data.by;
    return result;
  }
  throw new CheckError('unexpected', `non-decision status ${status}`);
}

/** A minimal injected POST, bearer-authenticated JSON — so this client never hardcodes a
 * specific HTTP client. */
export type FetchPostJsonBearer = (
  url: string,
  bearerToken: string,
  body: string,
) => Promise<{ status: number; body: string }>;

/** POSTs to `<issuerUrl>/api/v1/authz/check`. `issuerUrl` has no trailing-slash requirement. */
export async function checkPermission(
  post: FetchPostJsonBearer,
  issuerUrl: string,
  accessToken: string,
  permission: string,
  resource: Resource,
  context: unknown,
): Promise<Decision> {
  const body = JSON.stringify({ permission, resource, context });
  const url = `${issuerUrl.replace(/\/+$/, '')}/api/v1/authz/check`;
  const resp = await post(url, accessToken, body);
  return decodeAuthzResponse(resp.status, resp.body);
}
