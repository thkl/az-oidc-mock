import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { ensurePrivateFilePermissions, writePrivateFileAtomically } from "../private-file.js";

const HASH_ALGORITHM = "sha256";
const HASH_ITERATIONS = 310_000;
const HASH_KEY_LENGTH = 32;
const HASH_PREFIX = "pbkdf2-sha256";

/**
 * Manages the passwd file that stores secure-tenant password hashes.
 */
export class PasswordStore {
  /**
   * Creates a password store backed by passwd when a path is provided.
   */
  constructor(private readonly passwdPath?: string) {}

  /**
   * Creates or replaces the password hash for one tenant user.
   */
  setPassword(tenantId: string, userSub: string, password: string): void {
    if (!this.passwdPath) {
      throw new Error("Password store path is not configured");
    }

    const records = this.readRecords();
    const record = `${tenantId}:${userSub}:${createPasswordHash(password)}`;
    const existingIndex = records.findIndex((line) => isRecordFor(line, tenantId, userSub));
    if (existingIndex >= 0) {
      records[existingIndex] = record;
    } else {
      records.push(record);
    }
    this.writeRecords(records);
  }

  /**
   * Removes the password record for one tenant user.
   */
  deletePassword(tenantId: string, userSub: string): boolean {
    if (!this.passwdPath) {
      throw new Error("Password store path is not configured");
    }

    const records = this.readRecords();
    const filtered = records.filter((line) => !isRecordFor(line, tenantId, userSub));
    if (filtered.length === records.length) {
      return false;
    }
    this.writeRecords(filtered);
    return true;
  }

  /**
   * Verifies a plaintext password against the stored hash.
   */
  verify(tenantId: string, userSub: string, password: string): boolean {
    if (!this.passwdPath) {
      return false;
    }

    const hash = this.findHash(tenantId, userSub);
    return hash ? verifyPassword(password, hash) : false;
  }

  /**
   * Checks whether a password record exists for the user without exposing its hash.
   */
  hasPassword(tenantId: string, userSub: string): boolean {
    const hash = this.findHash(tenantId, userSub);
    return hash !== undefined && isPasswordHashShape(hash);
  }

  /**
   * Finds the encoded hash line for a tenant user.
   */
  private findHash(tenantId: string, userSub: string): string | undefined {
    if (!this.passwdPath || !fs.existsSync(this.passwdPath)) {
      return undefined;
    }

    const resolved = path.resolve(this.passwdPath);
    ensurePrivateFilePermissions(resolved);
    const lines = fs.readFileSync(resolved, "utf8").split(/\r?\n/);

    // Comment and blank lines allow operators to annotate the passwd file.
    for (const line of lines) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }

      const [recordTenantId, recordUserSub, ...hashParts] = trimmed.split(":");
      if (recordTenantId === tenantId && recordUserSub === userSub) {
        return hashParts.join(":");
      }
    }
    return undefined;
  }

  /**
   * Reads non-empty passwd records from disk.
   */
  private readRecords(): string[] {
    if (!this.passwdPath || !fs.existsSync(this.passwdPath)) {
      return [];
    }
    const resolved = path.resolve(this.passwdPath);
    ensurePrivateFilePermissions(resolved);
    return fs.readFileSync(resolved, "utf8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  /**
   * Atomically writes the passwd file so readers never see a partial update.
   */
  private writeRecords(records: string[]): void {
    if (!this.passwdPath) {
      throw new Error("Password store path is not configured");
    }

    const resolved = path.resolve(this.passwdPath);
    writePrivateFileAtomically(resolved, records.length > 0 ? `${records.join("\n")}\n` : "");
  }
}

/**
 * Creates a salted PBKDF2-SHA256 password hash record.
 */
export function createPasswordHash(password: string): string {
  const salt = crypto.randomBytes(16).toString("base64url");
  const hash = crypto.pbkdf2Sync(password, salt, HASH_ITERATIONS, HASH_KEY_LENGTH, HASH_ALGORITHM).toString("base64url");
  return `${HASH_PREFIX}$${HASH_ITERATIONS}$${salt}$${hash}`;
}

/**
 * Verifies a plaintext password against an encoded PBKDF2 hash.
 */
export function verifyPassword(password: string, encodedHash: string): boolean {
  const [prefix, iterationsText, salt, expectedHash] = encodedHash.split("$");
  const iterations = Number(iterationsText);
  if (prefix !== HASH_PREFIX || !Number.isInteger(iterations) || iterations <= 0 || !salt || !expectedHash) {
    return false;
  }

  const actual = crypto.pbkdf2Sync(password, salt, iterations, HASH_KEY_LENGTH, HASH_ALGORITHM);
  const expected = Buffer.from(expectedHash, "base64url");
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/**
 * Checks whether a passwd line belongs to a tenant user.
 */
function isRecordFor(line: string, tenantId: string, userSub: string): boolean {
  if (!line || line.startsWith("#")) {
    return false;
  }
  const [recordTenantId, recordUserSub] = line.split(":");
  return recordTenantId === tenantId && recordUserSub === userSub;
}

/**
 * Checks the stored hash envelope without doing a costly password derivation.
 */
function isPasswordHashShape(encodedHash: string): boolean {
  const [prefix, iterationsText, salt, expectedHash, extra] = encodedHash.split("$");
  const iterations = Number(iterationsText);
  if (
    prefix !== HASH_PREFIX || !Number.isInteger(iterations) || iterations <= 0 || iterations > 10_000_000 ||
    !salt || !expectedHash || extra !== undefined || !/^[A-Za-z0-9_-]+$/.test(salt) || !/^[A-Za-z0-9_-]+$/.test(expectedHash)
  ) {
    return false;
  }
  return Buffer.from(salt, "base64url").length === 16 && Buffer.from(expectedHash, "base64url").length === HASH_KEY_LENGTH;
}
