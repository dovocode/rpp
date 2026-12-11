import { loadNativeBinding, type NativeJwtInstance } from '../server/native.js';

export type JwtAlgorithm = 'HS256' | 'HS384' | 'HS512';

export interface JwtSignOptions {
  readonly alg?: JwtAlgorithm;
  /** Lifetime in seconds (sets `exp = now + expiresIn`). */
  readonly expiresIn?: number;
  /** Set `iat` automatically (defaults to true). */
  readonly includeIat?: boolean;
  readonly iss?: string;
  readonly sub?: string;
  readonly aud?: string | string[];
  readonly nbf?: number;
}

export interface JwtVerifyOptions {
  readonly alg?: JwtAlgorithm;
  readonly iss?: string;
  readonly aud?: string;
  /** Clock skew tolerance in seconds for `exp`/`nbf`. Defaults to 0. */
  readonly clockTolerance?: number;
}

export class JwtError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'JwtError';
  }
}

export interface JwtClient<TClaims extends Record<string, unknown> = Record<string, unknown>> {
  sign(payload: TClaims, options?: Omit<JwtSignOptions, 'alg'>): string;
  verify(token: string): TClaims;
  verifySafe(token: string): TClaims | null;
  decode(token: string): TClaims | null;
}

function enrichPayload(
  payload: Record<string, unknown>,
  options?: Omit<JwtSignOptions, 'alg'>,
): Record<string, unknown> {
  if (!options) return payload;
  const now = Math.floor(Date.now() / 1000);
  const out: Record<string, unknown> = { ...payload };
  if (options.includeIat !== false && out.iat === undefined) {
    out.iat = now;
  }
  if (options.expiresIn !== undefined && out.exp === undefined) {
    out.exp = now + options.expiresIn;
  }
  if (options.iss !== undefined && out.iss === undefined) out.iss = options.iss;
  if (options.sub !== undefined && out.sub === undefined) out.sub = options.sub;
  if (options.aud !== undefined && out.aud === undefined) out.aud = options.aud;
  if (options.nbf !== undefined && out.nbf === undefined) out.nbf = options.nbf;
  return out;
}

export function decodeJwt<TClaims extends Record<string, unknown> = Record<string, unknown>>(
  token: string,
): TClaims | null {
  const dot1 = token.indexOf('.');
  if (dot1 === -1) return null;
  const dot2 = token.indexOf('.', dot1 + 1);
  if (dot2 === -1 || token.indexOf('.', dot2 + 1) !== -1) return null;
  try {
    const json = Buffer.from(token.slice(dot1 + 1, dot2), 'base64url').toString('utf8');
    return JSON.parse(json) as TClaims;
  } catch {
    return null;
  }
}

/**
 * Creates a pre-computed native Rust HMAC JWT signer & verifier.
 * Pre-computing the key avoids hashing the secret on every sign/verify call.
 */
export function createJwt<TClaims extends Record<string, unknown> = Record<string, unknown>>(
  secret: string,
  options: JwtVerifyOptions = {},
): JwtClient<TClaims> {
  const binding = loadNativeBinding();
  const native: NativeJwtInstance = new binding.NativeJwt(
    secret,
    options.alg ?? 'HS256',
    options.iss ?? null,
    options.aud ?? null,
    options.clockTolerance ?? 0,
  );

  return {
    sign(payload: TClaims, signOptions?: Omit<JwtSignOptions, 'alg'>): string {
      const full = enrichPayload(payload, signOptions);
      return native.signJson(JSON.stringify(full));
    },
    verify(token: string): TClaims {
      try {
        return JSON.parse(native.verifyJson(token)) as TClaims;
      } catch (err) {
        throw new JwtError(err instanceof Error ? err.message : 'Invalid JWT');
      }
    },
    verifySafe(token: string): TClaims | null {
      const json = native.verifySafe(token);
      if (json === null) return null;
      try {
        return JSON.parse(json) as TClaims;
      } catch {
        return null;
      }
    },
    decode(token: string): TClaims | null {
      return decodeJwt<TClaims>(token);
    },
  };
}

export const jwt = {
  create: createJwt,
  decode: decodeJwt,

  sign<TClaims extends Record<string, unknown> = Record<string, unknown>>(
    payload: TClaims,
    secret: string,
    options?: JwtSignOptions,
  ): string {
    const binding = loadNativeBinding();
    const full = enrichPayload(payload, options);
    return binding.jwtSignHs(JSON.stringify(full), secret, options?.alg ?? 'HS256');
  },

  verify<TClaims extends Record<string, unknown> = Record<string, unknown>>(
    token: string,
    secret: string,
    options?: JwtVerifyOptions,
  ): TClaims {
    const binding = loadNativeBinding();
    try {
      const json = binding.jwtVerifyHs(
        token,
        secret,
        options?.alg ?? 'HS256',
        options?.iss ?? null,
        options?.aud ?? null,
        options?.clockTolerance ?? 0,
      );
      return JSON.parse(json) as TClaims;
    } catch (err) {
      throw new JwtError(err instanceof Error ? err.message : 'Invalid JWT');
    }
  },
} as const;
