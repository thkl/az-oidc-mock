import crypto from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { pathToFileURL } from "node:url";
import { Encrypter } from "age-encryption";

const BACKUP_PREFIX = "az-oidc-mock-";
const DEFAULT_RETENTION = 30;

type BackupOptions = {
  configPath: string;
  outputDir?: string;
  recipients: string[];
  passphrase?: string;
  retention: number;
};

type BackupFile = {
  archivePath: string;
  sourcePath: string;
  sizeBytes: number;
  sha256: string;
};

type FileInput = {
  archivePath: string;
  sourcePath: string;
  required?: boolean;
};

export type EncryptedBackup = {
  path: string;
  filename: string;
  includedFiles: string[];
};

/**
 * Creates a compressed, age-encrypted backup of the app's persistent state.
 */
export async function createEncryptedBackup(options: BackupOptions): Promise<EncryptedBackup> {
  if (options.recipients.length === 0 && options.passphrase === undefined) {
    throw new Error("Configure an age recipient or OIDC_MOCK_BACKUP_PASSPHRASE_FILE for encrypted backups");
  }
  if (options.recipients.length > 0 && options.passphrase !== undefined) {
    throw new Error("Configure either an age recipient or a backup passphrase, not both");
  }
  if (options.passphrase !== undefined && options.passphrase.length < 32) {
    throw new Error("Backup passphrase must contain at least 32 characters; use a randomly generated value");
  }

  const configPath = path.resolve(options.configPath);
  const configDir = path.dirname(configPath);
  const rawConfig = readConfig(configPath);
  const outputDir = path.resolve(options.outputDir ?? process.env.OIDC_MOCK_BACKUP_DIR ?? path.join(configDir, "backups"));
  const retention = options.retention;
  const backupId = `${new Date().toISOString().replace(/[:.]/g, "-")}-${crypto.randomBytes(4).toString("hex")}`;
  const outputPath = path.join(outputDir, `${BACKUP_PREFIX}${backupId}.tar.gz.age`);
  const temporaryOutputPath = path.join(outputDir, `.${path.basename(outputPath)}.tmp`);
  fs.mkdirSync(outputDir, { recursive: true, mode: 0o700 });
  const temporaryRoot = fs.mkdtempSync(path.join(os.tmpdir(), `${BACKUP_PREFIX}work-`));
  const payloadDir = path.join(temporaryRoot, "payload");
  fs.mkdirSync(payloadDir, { mode: 0o700 });

  try {
    const files = buildFileInputs(configPath, configDir, rawConfig);
    let includedFiles: BackupFile[] = [];
    let stableSnapshot = false;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const before = captureFileStates(files);
      includedFiles = [];
      for (const file of files) {
        const copied = await copyBackupFile(payloadDir, file);
        if (copied) includedFiles.push(copied);
      }
      const after = captureFileStates(files);
      if (sameFileStates(before, after)) {
        stableSnapshot = true;
        break;
      }
      fs.rmSync(payloadDir, { recursive: true, force: true });
      fs.mkdirSync(payloadDir, { mode: 0o700 });
    }
    if (!stableSnapshot) throw new Error("Persisted files changed during all backup attempts; retry when writes have settled");

    const manifest = {
      format: "az-oidc-mock-backup",
      version: 1,
      createdAt: new Date().toISOString(),
      configPath,
      sessionSecretSource: process.env.OIDC_MOCK_SESSION_SECRET !== undefined ? "environment" : "file",
      files: includedFiles
    };
    fs.writeFileSync(path.join(payloadDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, {
      encoding: "utf8",
      flag: "wx",
      mode: 0o600
    });

    await encryptTarball(payloadDir, temporaryOutputPath, options.recipients, options.passphrase);
    fs.chmodSync(temporaryOutputPath, 0o600);
    fs.renameSync(temporaryOutputPath, outputPath);
    pruneBackups(outputDir, retention);

    return {
      path: outputPath,
      filename: path.basename(outputPath),
      includedFiles: includedFiles.map((file) => file.archivePath)
    };
  } finally {
    fs.rmSync(temporaryRoot, { recursive: true, force: true });
    fs.rmSync(temporaryOutputPath, { force: true });
  }
}

/**
 * Creates an encrypted backup using the recipient and retention settings from the process environment.
 */
export function createConfiguredBackup(configPath: string): Promise<EncryptedBackup> {
  return createEncryptedBackup({
    configPath,
    outputDir: process.env.OIDC_MOCK_BACKUP_DIR,
    recipients: recipientsFromEnvironment(),
    passphrase: passphraseFromEnvironment(),
    retention: parseRetention(process.env.OIDC_MOCK_BACKUP_RETENTION ?? String(DEFAULT_RETENTION))
  });
}

function buildFileInputs(configPath: string, configDir: string, rawConfig: Record<string, unknown>): FileInput[] {
  const files: FileInput[] = [
    { archivePath: "files/config.json", sourcePath: configPath, required: true },
    { archivePath: "files/signing-key.json", sourcePath: path.join(configDir, "signing-key.json"), required: true },
    { archivePath: "files/passwd", sourcePath: path.join(configDir, "passwd") },
    { archivePath: "files/session-secret", sourcePath: path.join(configDir, "session-secret"), required: true },
    { archivePath: "files/refresh-tokens.json", sourcePath: path.join(configDir, "refresh-tokens.json") },
    { archivePath: "files/mfa.json", sourcePath: path.join(configDir, "mfa.json") },
    { archivePath: "files/passkeys.json", sourcePath: path.join(configDir, "passkeys.json") },
    { archivePath: "files/client-secret-rotations.json", sourcePath: path.join(configDir, "client-secret-rotations.json") },
    { archivePath: "files/client-secret-rotation.key", sourcePath: path.join(configDir, "client-secret-rotation.key"), required: true }
  ];

  const sessionSecret = process.env.OIDC_MOCK_SESSION_SECRET;
  if (sessionSecret !== undefined) {
    const normalizedSecret = sessionSecret.trim();
    if (normalizedSecret.length < 32) {
      throw new Error("OIDC_MOCK_SESSION_SECRET must contain at least 32 characters");
    }
    files[3] = {
      archivePath: "files/session-secret",
      sourcePath: "<OIDC_MOCK_SESSION_SECRET>"
    };
  }

  return addTlsFiles(files, configDir, rawConfig);
}

function addTlsFiles(
  files: FileInput[],
  configDir: string,
  rawConfig: Record<string, unknown>
): FileInput[] {
  const envKeyPath = process.env.OIDC_MOCK_TLS_KEY_PATH;
  const envCertPath = process.env.OIDC_MOCK_TLS_CERT_PATH;
  if (Boolean(envKeyPath) !== Boolean(envCertPath)) {
    throw new Error("OIDC_MOCK_TLS_KEY_PATH and OIDC_MOCK_TLS_CERT_PATH must be set together");
  }

  const rawTls = rawConfig.tls && typeof rawConfig.tls === "object" && !Array.isArray(rawConfig.tls)
    ? rawConfig.tls as Record<string, unknown>
    : undefined;
  const keyPath = envKeyPath ?? stringValue(rawTls?.keyPath);
  const certPath = envCertPath ?? stringValue(rawTls?.certPath);
  const autoGenerateOverride = process.env.OIDC_MOCK_TLS_AUTO_GENERATE?.toLowerCase();
  const autoGenerate = autoGenerateOverride === undefined
    ? rawTls?.autoGenerate === true
    : ["1", "true", "yes", "on"].includes(autoGenerateOverride);
  if (!rawTls && !envKeyPath && !envCertPath && !autoGenerate) return files;

  const resolvedKeyPath = keyPath ? path.resolve(keyPath) : path.join(configDir, "localhost-key.pem");
  const resolvedCertPath = certPath ? path.resolve(certPath) : path.join(configDir, "localhost-cert.pem");
  files.push(
    { archivePath: "files/tls-key.pem", sourcePath: resolvedKeyPath, required: true },
    { archivePath: "files/tls-cert.pem", sourcePath: resolvedCertPath, required: true }
  );
  return files;
}

function stringValue(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function captureFileStates(files: FileInput[]): Map<string, string> {
  const states = new Map<string, string>();
  for (const file of files) {
    if (file.sourcePath === "<OIDC_MOCK_SESSION_SECRET>") {
      states.set(file.sourcePath, "environment");
      continue;
    }
    try {
      const stat = fs.statSync(file.sourcePath, { bigint: true });
      if (!stat.isFile()) throw new Error(`Backup source is not a regular file: ${file.sourcePath}`);
      states.set(file.sourcePath, [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs].join(":"));
    } catch (error) {
      if (isMissingFile(error) && !file.required) {
        states.set(file.sourcePath, "missing");
        continue;
      }
      if (isMissingFile(error)) throw new Error(`Required backup file is missing: ${file.sourcePath}`);
      throw error;
    }
  }
  return states;
}

function sameFileStates(left: Map<string, string>, right: Map<string, string>): boolean {
  return left.size === right.size && [...left].every(([filePath, state]) => right.get(filePath) === state);
}

function isMissingFile(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}

function readConfig(configPath: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(configPath, "utf8"));
  } catch (error) {
    throw new Error(`Unable to read config file ${configPath}: ${errorMessage(error)}`);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Config file must contain a JSON object: ${configPath}`);
  }
  return parsed as Record<string, unknown>;
}

async function copyBackupFile(payloadDir: string, file: FileInput): Promise<BackupFile | undefined> {
  if (file.sourcePath === "<OIDC_MOCK_SESSION_SECRET>") {
    const secret = process.env.OIDC_MOCK_SESSION_SECRET?.trim();
    if (!secret) throw new Error("OIDC_MOCK_SESSION_SECRET is empty");
    const targetPath = path.join(payloadDir, file.archivePath);
    fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
    fs.writeFileSync(targetPath, `${secret}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    return describeBackupFile(targetPath, file.archivePath, file.sourcePath);
  }

  if (!fs.existsSync(file.sourcePath)) {
    if (file.required) throw new Error(`Required backup file is missing: ${file.sourcePath}`);
    return undefined;
  }
  if (!fs.statSync(file.sourcePath).isFile()) {
    throw new Error(`Backup source is not a regular file: ${file.sourcePath}`);
  }

  const targetPath = path.join(payloadDir, file.archivePath);
  fs.mkdirSync(path.dirname(targetPath), { recursive: true, mode: 0o700 });
  fs.copyFileSync(file.sourcePath, targetPath, fs.constants.COPYFILE_EXCL);
  fs.chmodSync(targetPath, 0o600);
  return describeBackupFile(targetPath, file.archivePath, file.sourcePath);
}

async function describeBackupFile(filePath: string, archivePath: string, sourcePath: string): Promise<BackupFile> {
  const hash = crypto.createHash("sha256");
  for await (const chunk of fs.createReadStream(filePath)) {
    hash.update(chunk as Buffer);
  }
  return {
    archivePath,
    sourcePath,
    sizeBytes: fs.statSync(filePath).size,
    sha256: hash.digest("hex")
  };
}

async function encryptTarball(
  payloadDir: string,
  outputPath: string,
  recipients: string[],
  passphrase?: string
): Promise<void> {
  const encrypter = new Encrypter();
  if (passphrase !== undefined) {
    encrypter.setPassphrase(passphrase);
  } else {
    for (const recipient of recipients) addAgeRecipient(encrypter, recipient);
  }

  const tar = spawn("tar", ["-czf", "-", "-C", payloadDir, "."], {
    stdio: ["ignore", "pipe", "pipe"]
  });
  const tarResultPromise = observeProcess(tar, "tar");

  try {
    if (!tar.stdout) throw new Error("tar did not provide an output stream");
    const encryptedStream = await encrypter.encrypt(Readable.toWeb(tar.stdout) as ReadableStream<Uint8Array>);
    await pipeline(
      Readable.fromWeb(encryptedStream as unknown as Parameters<typeof Readable.fromWeb>[0]),
      fs.createWriteStream(outputPath, { flags: "wx", mode: 0o600 })
    );
  } catch (error) {
    tar.kill();
    await tarResultPromise;
    throw error;
  }

  const tarResult = await tarResultPromise;
  if (tarResult.error) throw new Error(`Unable to start tar: ${errorMessage(tarResult.error)}`);
  if (tarResult.code !== 0) throw new Error(`tar failed: ${tarResult.stderr || `exit code ${tarResult.code}`}`);
}

type ProcessResult = { code: number | null; stderr: string; error?: Error };

function observeProcess(child: ChildProcess, command: string): Promise<ProcessResult> {
  return new Promise((resolve) => {
    let stderr = "";
    child.stderr?.setEncoding("utf8");
    child.stderr?.on("data", (chunk: string) => {
      stderr = `${stderr}${chunk}`.slice(-4000);
    });
    child.once("error", (error) => resolve({ code: null, stderr, error: new Error(`${command}: ${error.message}`) }));
    child.once("close", (code) => resolve({ code, stderr: stderr.trim() }));
  });
}

function pruneBackups(outputDir: string, retention: number): void {
  const backups = fs.readdirSync(outputDir)
    .filter((name) => name.startsWith(BACKUP_PREFIX) && name.endsWith(".tar.gz.age"))
    .map((name) => ({ name, mtimeMs: fs.statSync(path.join(outputDir, name)).mtimeMs }))
    .sort((left, right) => right.mtimeMs - left.mtimeMs);

  for (const backup of backups.slice(retention)) {
    fs.unlinkSync(path.join(outputDir, backup.name));
  }
}

function parseOptions(argv: string[]): BackupOptions | "help" {
  let configPath = process.env.CONFIG_PATH ?? "config.json";
  let outputDir = process.env.OIDC_MOCK_BACKUP_DIR;
  let retention = parseRetention(process.env.OIDC_MOCK_BACKUP_RETENTION ?? String(DEFAULT_RETENTION));
  const recipients: string[] = [];
  let recipientOptionSeen = false;

  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === "--help" || arg === "-h") return "help";
    if (arg === "--recipient") {
      if (!recipientOptionSeen) {
        recipients.length = 0;
        recipientOptionSeen = true;
      }
      recipients.push(requireArgument(argv, ++index, arg));
    } else if (arg === "--config") {
      configPath = requireArgument(argv, ++index, arg);
    } else if (arg === "--output-dir") {
      outputDir = requireArgument(argv, ++index, arg);
    } else if (arg === "--retention") {
      retention = parseRetention(requireArgument(argv, ++index, arg));
    } else {
      throw new Error(`Unknown option: ${arg}`);
    }
  }

  return {
    configPath,
    outputDir,
    recipients: recipientOptionSeen ? recipients : recipientsFromEnvironment(),
    passphrase: recipientOptionSeen ? undefined : passphraseFromEnvironment(),
    retention
  };
}

function parseRecipients(value: string | undefined): string[] {
  return value ? value.split(",").map((recipient) => unquote(recipient.trim())).filter(Boolean) : [];
}

function recipientsFromEnvironment(): string[] {
  const filePath = process.env.OIDC_MOCK_BACKUP_AGE_RECIPIENT_FILE;
  if (filePath !== undefined) {
    let contents: string;
    try {
      contents = fs.readFileSync(filePath, "utf8").trim();
    } catch (error) {
      throw new Error(`Unable to read OIDC_MOCK_BACKUP_AGE_RECIPIENT_FILE (${filePath}): ${errorMessage(error)}`);
    }
    if (!contents) throw new Error(`OIDC_MOCK_BACKUP_AGE_RECIPIENT_FILE is empty: ${filePath}`);
    return parseRecipients(contents);
  }

  return parseRecipients(
    process.env.OIDC_MOCK_BACKUP_AGE_RECIPIENTS ?? process.env.OIDC_MOCK_BACKUP_AGE_RECIPIENT
  );
}

function passphraseFromEnvironment(): string | undefined {
  const filePath = process.env.OIDC_MOCK_BACKUP_PASSPHRASE_FILE;
  let passphrase: string | undefined;
  if (filePath !== undefined) {
    try {
      passphrase = fs.readFileSync(filePath, "utf8").trim();
    } catch (error) {
      throw new Error(`Unable to read OIDC_MOCK_BACKUP_PASSPHRASE_FILE (${filePath}): ${errorMessage(error)}`);
    }
  } else if (process.env.OIDC_MOCK_BACKUP_PASSPHRASE !== undefined) {
    passphrase = process.env.OIDC_MOCK_BACKUP_PASSPHRASE.trim();
  }

  if (passphrase === "") {
    throw new Error("Configured backup passphrase is empty");
  }
  return passphrase;
}

function unquote(value: string): string {
  if (value.length >= 2 && ((value[0] === '"' && value.at(-1) === '"') || (value[0] === "'" && value.at(-1) === "'"))) {
    return value.slice(1, -1).trim();
  }
  return value;
}

function addAgeRecipient(encrypter: Encrypter, recipient: string): void {
  const normalizedRecipient = unquote(recipient.trim());
  if (normalizedRecipient.toUpperCase().startsWith("AGE-SECRET-KEY-")) {
    throw new Error("OIDC_MOCK_BACKUP_AGE_RECIPIENT must be the public age recipient beginning with age1, not a private AGE-SECRET-KEY identity");
  }
  if (!normalizedRecipient.startsWith("age1")) {
    throw new Error("Unsupported age recipient format; use a public age recipient beginning with age1, or set OIDC_MOCK_BACKUP_PASSPHRASE_FILE for a secret passphrase");
  }
  try {
    encrypter.addRecipient(normalizedRecipient);
  } catch (error) {
    throw new Error(`Invalid public age recipient: ${errorMessage(error)}`, { cause: error });
  }
}

function parseRetention(value: string): number {
  const retention = Number(value);
  if (!Number.isInteger(retention) || retention < 1) {
    throw new Error("Backup retention must be a positive integer");
  }
  return retention;
}

function requireArgument(argv: string[], index: number, option: string): string {
  const value = argv[index];
  if (!value || value.startsWith("--")) throw new Error(`${option} requires a value`);
  return value;
}

function printHelp(): void {
  process.stdout.write(`Usage: node dist/backup.js [options]\n\n`);
  process.stdout.write(`Options:\n`);
  process.stdout.write(`  --recipient <age-recipient>  Repeat for additional public recipients\n`);
  process.stdout.write(`  --config <path>              Config file (default: CONFIG_PATH or config.json)\n`);
  process.stdout.write(`  --output-dir <path>          Backup directory (default: config directory/backups)\n`);
  process.stdout.write(`  --retention <count>          Number of encrypted backups to keep (default: 30)\n`);
  process.stdout.write(`  --help                       Show this help\n\n`);
  process.stdout.write(`Recipients can be set with OIDC_MOCK_BACKUP_AGE_RECIPIENTS (comma-separated) or read from OIDC_MOCK_BACKUP_AGE_RECIPIENT_FILE.\n`);
  process.stdout.write(`Passphrases can be set with OIDC_MOCK_BACKUP_PASSPHRASE or read from OIDC_MOCK_BACKUP_PASSPHRASE_FILE.\n`);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function main(): Promise<void> {
  process.umask(0o077);
  const options = parseOptions(process.argv.slice(2));
  if (options === "help") {
    printHelp();
    return;
  }
  const backup = await createEncryptedBackup(options);
  process.stdout.write(`Encrypted backup written: ${backup.path}\n`);
  process.stdout.write(`Included ${backup.includedFiles.length} files: ${backup.includedFiles.join(", ")}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  main().catch((error: unknown) => {
    process.stderr.write(`Backup failed: ${errorMessage(error)}\n`);
    process.exitCode = 1;
  });
}
