import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { exportJWK, exportPKCS8, generateKeyPair, importJWK, importPKCS8, type JWK } from "jose";
import { ensurePrivateFilePermissions } from "../private-file.js";

const DEFAULT_SIGNING_KEY_ID = "mock-key-1";

export type SigningKeyWarning = (message: string, error: unknown) => void;

export type SigningKeys = {
  kid: string;
  privateKey: CryptoKey;
  jwks: { keys: JWK[] };
};

/**
 * Loads or creates the RSA signing key pair and public JWKS document.
 */
export async function createSigningKeys(keyPath?: string, onWarning?: SigningKeyWarning): Promise<SigningKeys> {
  if (keyPath) {
    return loadOrCreateSigningKeys(keyPath, onWarning);
  }

  return generateSigningKeys();
}

async function loadOrCreateSigningKeys(keyPath: string, onWarning?: SigningKeyWarning): Promise<SigningKeys> {
  const resolved = path.resolve(keyPath);
  try {
    return await readSigningKeys(resolved);
  } catch (error) {
    if (!isMissingFile(error)) {
      reportWarning(onWarning, "Persisted signing key is invalid; persistence is disabled and an ephemeral key will be used", error);
      return generateSigningKeys();
    }
  }

  const generated = await generateSigningKeys();
  const temporaryPath = `${resolved}.${process.pid}.${crypto.randomBytes(8).toString("hex")}.tmp`;

  try {
    const privateKeyPem = await exportPKCS8(generated.privateKey);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(temporaryPath, privateKeyPem, {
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
      try {
        return await readSigningKeys(resolved);
      } catch (readError) {
        reportWarning(onWarning, "Could not load the signing key created by another process; an ephemeral key will be used", readError);
        return generated;
      }
    }
  } catch (error) {
    reportWarning(onWarning, "Could not persist the signing key; persistence is disabled and an ephemeral key will be used", error);
    return generated;
  } finally {
    try {
      fs.rmSync(temporaryPath, { force: true });
    } catch {
      // Preserve startup if cleanup is blocked by a read-only or unavailable data directory.
    }
  }
}

async function readSigningKeys(keyPath: string): Promise<SigningKeys> {
  if (!fs.statSync(keyPath).isFile()) {
    throw new Error(`Signing key path is not a regular file: ${keyPath}`);
  }
  ensurePrivateFilePermissions(keyPath);
  const contents = fs.readFileSync(keyPath, "utf8").trim();
  let privateKey: CryptoKey;
  let kid = DEFAULT_SIGNING_KEY_ID;
  let sourceJwk: JWK;

  if (contents.startsWith("{")) {
    // Continue accepting JWK files produced by earlier versions.
    const parsed: unknown = JSON.parse(contents);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Signing key file is invalid: ${keyPath}`);
    }
    sourceJwk = parsed as JWK;
    if (
      sourceJwk.kty !== "RSA" ||
      sourceJwk.alg !== "RS256" ||
      typeof sourceJwk.kid !== "string" ||
      sourceJwk.kid.length === 0 ||
      !["n", "e", "d", "p", "q", "dp", "dq", "qi"].every((name) =>
        typeof (sourceJwk as Record<string, unknown>)[name] === "string"
      )
    ) {
      throw new Error(`Signing key file must contain a private RS256 RSA key or PKCS#8 PEM string: ${keyPath}`);
    }
    const imported = await importJWK(sourceJwk as JWK & { kty: "RSA" }, "RS256");
    if (!(imported instanceof CryptoKey)) {
      throw new Error(`Signing key file did not contain an asymmetric key: ${keyPath}`);
    }
    privateKey = imported;
    kid = sourceJwk.kid;
  } else {
    privateKey = await importPKCS8(contents, "RS256", { extractable: true });
    sourceJwk = await exportJWK(privateKey);
  }

  sourceJwk.kid = kid;
  sourceJwk.use = "sig";
  sourceJwk.alg = "RS256";

  return {
    kid,
    privateKey,
    jwks: { keys: [publicJwkFromPrivate(sourceJwk)] }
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

function reportWarning(onWarning: SigningKeyWarning | undefined, message: string, error: unknown): void {
  if (onWarning) {
    onWarning(message, error);
    return;
  }
  process.stderr.write(`${message}: ${error instanceof Error ? error.message : String(error)}\n`);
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
  const kid = DEFAULT_SIGNING_KEY_ID;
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
