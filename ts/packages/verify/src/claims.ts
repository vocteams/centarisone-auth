/** The neutral claim set centarisone puts in a user access token. Mirrors centarisone's own
 * `AccessClaims` exactly — never invent a claim not in that contract. */
export interface AccessClaims {
  iss: string;
  sub: string;
  aud: string;
  exp: number;
  iat: number;
  jti: string;
  client_id: string;
  scope: string;
  sid: string;
  email?: string;
  name?: string;
  org_id?: string;
  roles: string[];
  permissions: string[];
}
