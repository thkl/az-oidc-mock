import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { exportJWK, generateKeyPair, importJWK, type JWK } from "jose";
import { ensurePrivateFilePermissions } from "../private-file.js";

export type SigningKeys = {
  kid: string;
  privateKey: CryptoKey;
  jwks: { keys: JWK[] };
};

/**
 * Loads or creates the RSA signing key pair and public JWKS document.
 */
export async function createSigningKeys(keyPath?: string): Promise<SigningKeys> {
  if (keyPath) {
    return loadOrCreateSigningKeys(keyPath);
  }

  return generateSigningKeys();
}

async function loadOrCreateSigningKeys(keyPath: string): Promise<SigningKeys> {
  const resolved = path.resolve(keyPath);
  try {
    return await readSigningKeys(resolved);
  } catch (error) {
    if (!isMissingFile(error)) throw error;
  }

  const generated = await generateSigningKeys();
  const privateJwk = await exportJWK(generated.privateKey);
  privateJwk.kid = generated.kid;
  privateJwk.use = "sig";
  privateJwk.alg = "RS256";
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  const temporaryPath = `${resolved}.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`;

  try {
    fs.writeFileSync(temporaryPath, `${JSON.stringify(privateJwk)}\n`, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600
    });
    try {
      // Link only a fully written key so concurrent starts cannot read a partial JWK.
      fs.linkSync(temporaryPath, resolved);
      fs.chmodSync(resolved, 0o600);
      return generated;
    } catch (error) {
      if (!isAlreadyExists(error)) throw error;
      return readSigningKeys(resolved);
    }
  } finally {
    fs.rmSync(temporaryPath, { force: true });
  }
}

async function readSigningKeys(keyPath: string): Promise<SigningKeys> {
  ensurePrivateFilePermissions(keyPath);
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(keyPath, "utf8"));
  } catch (error) {
    throw new Error(`Signing key file is not valid JSON: ${keyPath}`, { cause: error });
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Signing key file is invalid: ${keyPath}`);
  }

  const privateJwk = parsed as JWK;
  if (
    privateJwk.kty !== "RSA" ||
    privateJwk.alg !== "RS256" ||
    typeof privateJwk.kid !== "string" ||
    privateJwk.kid.length === 0 ||
    !["n", "e", "d", "p", "q", "dp", "dq", "qi"].every((name) =>
      typeof (privateJwk as Record<string, unknown>)[name] === "string"
    )
  ) {
    throw new Error(`Signing key file must contain a private RS256 RSA JWK: ${keyPath}`);
  }

  const privateKey = await importJWK(privateJwk as JWK & { kty: "RSA" }, "RS256");
  if (!(privateKey instanceof CryptoKey)) {
    throw new Error(`Signing key file did not contain an asymmetric key: ${keyPath}`);
  }

  return {
    kid: privateJwk.kid,
    privateKey,
    jwks: { keys: [publicJwkFromPrivate(privateJwk)] }
  };
}

function publicJwkFromPrivate(privateJwk: JWK): JWK {
  return {
    kty: "RSA",
    n: privateJwk.n,
    e: privateJwk.e,
    kid: privateJwk.kid,
    use: "sig",
    alg: "RS256"
  };
}

function isMissingFile(error: unknown): boolean {
  return isNodeError(error) && error.code === "ENOENT";
}

function isAlreadyExists(error: unknown): boolean {
  return isNodeError(error) && error.code === "EEXIST";
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return error instanceof Error && "code" in error;
}

/**
 * Generates an ephemeral RSA signing key pair and its public JWKS document.
 */
async function generateSigningKeys(): Promise<SigningKeys> {
  const kid = "mock-key-1";
  const { privateKey, publicKey } = await generateKeyPair("RS256", { extractable: true });
  const publicJwk = await exportJWK(publicKey);
  publicJwk.kid = kid;
  publicJwk.use = "sig";
  publicJwk.alg = "RS256";

  return {
    kid,
    privateKey,
    jwks: { keys: [publicJwk] }
  };
}
