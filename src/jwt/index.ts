import { loadNativeBinding, type NativeJwtInstance } from '../server/native.js';

export type SymmetricJwtAlgorithm = 'HS256' | 'HS384' | 'HS512';
export type AsymmetricJwtAlgorithm = 'RS256' | 'RS384' | 'RS512' | 'ES256' | 'ES384' | 'EdDSA';
export type JwtAlgorithm = SymmetricJwtAlgorithm | AsymmetricJwtAlgorithm;

export type JwtKeyInput = string | Uint8Array | Record<string, unknown>;

export interface JwtHeader {
  readonly alg?: string;
  readonly typ?: string;
  readonly kid?: string;
  readonly [key: string]: unknown;
}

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

export interface CreateAsymmetricJwtOptions {
  readonly alg: AsymmetricJwtAlgorithm;
  /** PEM-encoded PKCS#8 (or PKCS#1 RSA) private key for signing. */
  readonly privateKey?: string | Uint8Array;
  /** PEM-encoded SPKI/PKCS#1 public key OR JWK object/JSON string for verification. */
  readonly publicKey?: JwtKeyInput;
  readonly iss?: string;
  readonly aud?: string;
  readonly clockTolerance?: number;
}

export interface CreateSymmetricJwtOptions extends JwtVerifyOptions {
  readonly secret: string;
  readonly alg?: SymmetricJwtAlgorithm;
}

export type CreateJwtConfig = CreateSymmetricJwtOptions | CreateAsymmetricJwtOptions;

export interface JwkKey extends Record<string, unknown> {
  readonly kty: string;
  readonly kid?: string;
  readonly alg?: string;
  readonly crv?: string;
  readonly use?: string;
}

export interface JwksVerifierOptions {
  /** JWKS endpoint URL (e.g. `https://auth.example.com/.well-known/jwks.json`). */
  readonly uri: string;
  /** Cache TTL in milliseconds before refreshing JWKS. Defaults to 300_000 (5 minutes). */
  readonly cacheTtlMs?: number;
  /** Restrict accepted algorithms (defaults to all asymmetric algorithms). */
  readonly algorithms?: readonly AsymmetricJwtAlgorithm[];
  readonly iss?: string;
  readonly aud?: string;
  readonly clockTolerance?: number;
  /** Custom `fetch` implementation (defaults to global `fetch`). */
  readonly fetch?: typeof fetch;
}

export interface JwksVerifier<TClaims extends Record<string, unknown> = Record<string, unknown>> {
  verify(token: string): Promise<TClaims>;
  verifySafe(token: string): Promise<TClaims | null>;
  refresh(): Promise<void>;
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

const SYMMETRIC_ALGS = new Set<string>(['HS256', 'HS384', 'HS512']);

export function isSymmetricJwtAlgorithm(alg?: string): alg is SymmetricJwtAlgorithm {
  return !alg || SYMMETRIC_ALGS.has(alg);
}

export function normalizeJwtKey(key: JwtKeyInput | undefined): string | null {
  if (key === undefined) return null;
  if (typeof key === 'string') return key;
  if (key instanceof Uint8Array) return Buffer.from(key).toString('utf8');
  return JSON.stringify(key);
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

export function decodeJwtHeader(token: string): JwtHeader | null {
  const dot1 = token.indexOf('.');
  if (dot1 <= 0) return null;
  try {
    const json = Buffer.from(token.slice(0, dot1), 'base64url').toString('utf8');
    return JSON.parse(json) as JwtHeader;
  } catch {
    return null;
  }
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

function wrapNativeJwt<TClaims extends Record<string, unknown>>(
  native: NativeJwtInstance,
): JwtClient<TClaims> {
  return {
    sign(payload: TClaims, signOptions?: Omit<JwtSignOptions, 'alg'>): string {
      const full = enrichPayload(payload, signOptions);
      try {
        return native.signJson(JSON.stringify(full));
      } catch (err) {
        throw new JwtError(err instanceof Error ? err.message : 'Failed to sign JWT');
      }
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

/**
 * Creates a pre-computed native Rust JWT signer & verifier.
 *
 * Supports:
 * - Symmetric HMAC: `createJwt('secret', { alg: 'HS256' })`
 * - Asymmetric RSA/ECDSA/Ed25519: `createJwt({ alg: 'RS256', privateKey, publicKey })`
 *   (accepts PEM strings/Buffers or JWK objects for `publicKey`)
 */
export function createJwt<TClaims extends Record<string, unknown> = Record<string, unknown>>(
  secret: string,
  options?: JwtVerifyOptions,
): JwtClient<TClaims>;
export function createJwt<TClaims extends Record<string, unknown> = Record<string, unknown>>(
  config: CreateJwtConfig,
): JwtClient<TClaims>;
export function createJwt<TClaims extends Record<string, unknown> = Record<string, unknown>>(
  secretOrConfig: string | CreateJwtConfig,
  options: JwtVerifyOptions = {},
): JwtClient<TClaims> {
  const binding = loadNativeBinding();
  if (typeof secretOrConfig === 'string') {
    const native = new binding.NativeJwt(
      secretOrConfig,
      options.alg ?? 'HS256',
      options.iss ?? null,
      options.aud ?? null,
      options.clockTolerance ?? 0,
    );
    return wrapNativeJwt<TClaims>(native);
  }

  if ('secret' in secretOrConfig && secretOrConfig.secret !== undefined) {
    const native = new binding.NativeJwt(
      secretOrConfig.secret,
      secretOrConfig.alg ?? 'HS256',
      secretOrConfig.iss ?? null,
      secretOrConfig.aud ?? null,
      secretOrConfig.clockTolerance ?? 0,
    );
    return wrapNativeJwt<TClaims>(native);
  }

  const asym = secretOrConfig as CreateAsymmetricJwtOptions;
  const native = binding.NativeJwt.asymmetric(
    asym.alg,
    normalizeJwtKey(asym.privateKey),
    normalizeJwtKey(asym.publicKey),
    asym.iss ?? null,
    asym.aud ?? null,
    asym.clockTolerance ?? 0,
  );
  return wrapNativeJwt<TClaims>(native);
}

function inferAlgFromJwk(jwk: JwkKey, headerAlg?: string): AsymmetricJwtAlgorithm | null {
  if (
    headerAlg === 'RS256' ||
    headerAlg === 'RS384' ||
    headerAlg === 'RS512' ||
    headerAlg === 'ES256' ||
    headerAlg === 'ES384' ||
    headerAlg === 'EdDSA'
  ) {
    return headerAlg;
  }
  if (
    jwk.alg === 'RS256' ||
    jwk.alg === 'RS384' ||
    jwk.alg === 'RS512' ||
    jwk.alg === 'ES256' ||
    jwk.alg === 'ES384' ||
    jwk.alg === 'EdDSA'
  ) {
    return jwk.alg;
  }
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') return 'EdDSA';
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') return 'ES256';
  if (jwk.kty === 'EC' && jwk.crv === 'P-384') return 'ES384';
  if (jwk.kty === 'RSA') return 'RS256';
  return null;
}

/**
 * Creates a JWKS remote key verifier backed by Rust `ring` signature verification.
 * Caches compiled `NativeJwt` verifiers by `kid` + `alg` and automatically refreshes
 * on cache expiry or when an unknown `kid` is encountered (key rotation).
 */
export function createJwksVerifier<
  TClaims extends Record<string, unknown> = Record<string, unknown>,
>(options: JwksVerifierOptions): JwksVerifier<TClaims> {
  const binding = loadNativeBinding();
  const cacheTtlMs = options.cacheTtlMs ?? 300_000;
  const fetchFn = options.fetch ?? globalThis.fetch;
  const allowedAlgs = options.algorithms ? new Set<string>(options.algorithms) : null;

  let keys: JwkKey[] = [];
  let fetchedAt = 0;
  let inFlightRefresh: Promise<void> | null = null;
  const compiledCache = new Map<string, NativeJwtInstance>();

  const refresh = async (): Promise<void> => {
    if (inFlightRefresh) return inFlightRefresh;
    inFlightRefresh = (async () => {
      const res = await fetchFn(options.uri, {
        headers: { accept: 'application/json' },
      });
      if (!res.ok) {
        throw new JwtError(`Failed to fetch JWKS from ${options.uri} (HTTP ${res.status})`);
      }
      const body = (await res.json()) as { keys?: JwkKey[] };
      if (!body || !Array.isArray(body.keys)) {
        throw new JwtError('Invalid JWKS response: missing keys array');
      }
      keys = body.keys.filter((k) => !k.use || k.use === 'sig');
      fetchedAt = Date.now();
      compiledCache.clear();
    })().finally(() => {
      inFlightRefresh = null;
    });
    return inFlightRefresh;
  };

  const getVerifierForHeader = async (
    hdr: JwtHeader,
    allowRefreshOnMiss: boolean,
  ): Promise<NativeJwtInstance> => {
    if (keys.length === 0 || Date.now() - fetchedAt > cacheTtlMs) {
      await refresh();
    }
    const findKey = (): JwkKey | undefined => {
      if (hdr.kid) {
        return keys.find((k) => k.kid === hdr.kid);
      }
      if (keys.length === 1) return keys[0];
      return keys.find((k) => !hdr.alg || !k.alg || k.alg === hdr.alg);
    };

    let matched = findKey();
    if (!matched && allowRefreshOnMiss) {
      await refresh();
      matched = findKey();
    }
    if (!matched) {
      throw new JwtError(hdr.kid ? `Unknown JWKS key id: ${hdr.kid}` : 'No matching JWK found');
    }
    const alg = inferAlgFromJwk(matched, hdr.alg);
    if (!alg) {
      throw new JwtError(`Unsupported JWK algorithm: ${hdr.alg ?? matched.alg ?? matched.kty}`);
    }
    if (allowedAlgs && !allowedAlgs.has(alg)) {
      throw new JwtError(`JWT algorithm ${alg} is not allowed`);
    }
    const cacheKey = `${matched.kid ?? ''}::${alg}`;
    let native = compiledCache.get(cacheKey);
    if (!native) {
      native = binding.NativeJwt.asymmetric(
        alg,
        null,
        JSON.stringify(matched),
        options.iss ?? null,
        options.aud ?? null,
        options.clockTolerance ?? 0,
      );
      compiledCache.set(cacheKey, native);
    }
    return native;
  };

  const verify = async (token: string): Promise<TClaims> => {
    const hdr = decodeJwtHeader(token);
    if (!hdr) throw new JwtError('Malformed JWT header');
    const native = await getVerifierForHeader(hdr, true);
    try {
      return JSON.parse(native.verifyJson(token)) as TClaims;
    } catch (err) {
      throw new JwtError(err instanceof Error ? err.message : 'Invalid JWT');
    }
  };

  return {
    verify,
    async verifySafe(token: string): Promise<TClaims | null> {
      try {
        return await verify(token);
      } catch {
        return null;
      }
    },
    refresh,
  };
}

export const jwt = {
  create: createJwt,
  jwks: createJwksVerifier,
  decode: decodeJwt,
  decodeHeader: decodeJwtHeader,

  sign<TClaims extends Record<string, unknown> = Record<string, unknown>>(
    payload: TClaims,
    secretOrPrivateKey: string | Uint8Array,
    options?: JwtSignOptions,
  ): string {
    const binding = loadNativeBinding();
    const full = enrichPayload(payload, options);
    const alg = options?.alg ?? 'HS256';
    const keyStr =
      typeof secretOrPrivateKey === 'string'
        ? secretOrPrivateKey
        : Buffer.from(secretOrPrivateKey).toString('utf8');
    try {
      if (isSymmetricJwtAlgorithm(alg)) {
        return binding.jwtSignHs(JSON.stringify(full), keyStr, alg);
      }
      return binding.jwtSignAsymmetric(JSON.stringify(full), keyStr, alg);
    } catch (err) {
      throw new JwtError(err instanceof Error ? err.message : 'Failed to sign JWT');
    }
  },

  verify<TClaims extends Record<string, unknown> = Record<string, unknown>>(
    token: string,
    secretOrPublicKey: JwtKeyInput,
    options?: JwtVerifyOptions,
  ): TClaims {
    const binding = loadNativeBinding();
    const alg = options?.alg ?? 'HS256';
    const keyStr = normalizeJwtKey(secretOrPublicKey) ?? '';
    try {
      const json = isSymmetricJwtAlgorithm(alg)
        ? binding.jwtVerifyHs(
            token,
            keyStr,
            alg,
            options?.iss ?? null,
            options?.aud ?? null,
            options?.clockTolerance ?? 0,
          )
        : binding.jwtVerifyAsymmetric(
            token,
            keyStr,
            alg,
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
