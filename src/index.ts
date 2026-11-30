import fs from "node:fs";
import crypto from "node:crypto";
import https from "node:https";
import path from "node:path";
import { createApp } from "./app.js";
import { createBootstrapConfig, loadConfig, watchConfig } from "./config.js";
import { createLogger } from "./logger.js";
import { createSigningKeys } from "./oidc/keys.js";
import { MfaStore } from "./oidc/mfa.js";
import { PasskeyStore } from "./oidc/passkeys.js";
import { PasswordStore } from "./oidc/passwords.js";
import { OidcState } from "./oidc/state.js";
import { loadTlsOptions } from "./tls.js";
import { loadOrCreateSessionSecret } from "./oidc/session.js";
import { isAdminSetupComplete } from "./routes/admin.js";
import {
  ClientSecretRotationStore,
  loadOrCreateClientSecretRotationKey,
  parseClientSecretRotationAllowlist
} from "./oidc/client-secret-rotation.js";

const configPath = process.env.CONFIG_PATH ?? "config.json";
const signingKeyPath = path.join(path.dirname(path.resolve(configPath)), "signing-key.json");
const refreshTokenStorePath = path.join(path.dirname(path.resolve(configPath)), "refresh-tokens.json");
const passwdPath = path.join(path.dirname(path.resolve(configPath)), "passwd");
const passkeyStorePath = path.join(path.dirname(path.resolve(configPath)), "passkeys.json");
const mfaStorePath = path.join(path.dirname(path.resolve(configPath)), "mfa.json");
const adminToken = process.env.OIDC_MOCK_ADMIN_TOKEN;
if (process.env.OIDC_MOCK_ROTATION_API_TOKEN) {
  throw new Error("OIDC_MOCK_ROTATION_API_TOKEN is no longer supported; use client-authenticated rotation tokens");
}
const rotationManagerId = process.env.OIDC_MOCK_ROTATION_MANAGER_ID || "configured-secret-manager";
const rotationApiAllowlist = parseClientSecretRotationAllowlist(process.env.OIDC_MOCK_ROTATION_ALLOWLIST);
const configuredSessionSecret = process.env.OIDC_MOCK_SESSION_SECRET;
let sessionSecret: string;
if (configuredSessionSecret !== undefined) {
  const trimmedSecret = configuredSessionSecret.trim();
  if (trimmedSecret.length < 32) {
    throw new Error("OIDC_MOCK_SESSION_SECRET must contain at least 32 characters");
  }
  sessionSecret = trimmedSecret;
} else {
  sessionSecret = loadOrCreateSessionSecret(
    path.join(path.dirname(path.resolve(configPath)), "session-secret")
  );
}
const configFileExists = fs.existsSync(path.resolve(configPath));
let config = configFileExists ? loadConfig(configPath) : createBootstrapConfig();
const rotationStorePath = path.join(path.dirname(path.resolve(configPath)), "client-secret-rotations.json");
const rotationStoreExists = fs.existsSync(rotationStorePath);
const rotationStoreKeyPath = path.join(path.dirname(path.resolve(configPath)), "client-secret-rotation.key");
const clientSecretRotationStore = new ClientSecretRotationStore(
  rotationStorePath,
  loadOrCreateClientSecretRotationKey(rotationStoreKeyPath, rotationStoreExists)
);
clientSecretRotationStore?.synchronizeConfig(config);
const logger = createLogger(config.logging);
const keys = await createSigningKeys(signingKeyPath, (message, error) => {
  logger.warn(message, {
    signingKeyPath,
    error: error instanceof Error ? error.message : String(error)
  });
});
const state = new OidcState(refreshTokenStorePath);
const passwordStore = new PasswordStore(passwdPath);
const bootstrapSetupKey = isAdminSetupComplete(config, passwordStore)
  ? undefined
  : crypto.randomBytes(32).toString("base64url");
const passkeyStore = new PasskeyStore(passkeyStorePath);
const mfaStore = new MfaStore(mfaStorePath);
let configWatcherStarted = false;

function startConfigWatcher(): void {
  if (configWatcherStarted || !fs.existsSync(path.resolve(configPath))) return;
  configWatcherStarted = true;
  watchConfig(configPath, (reloaded) => {
    // Hot reload publishes only configs that passed validation.
    config = reloaded;
    try {
      logger.configure?.(reloaded.logging);
    } catch (error) {
      logger.error("logging configuration reload failed; keeping the previous transport", {
        configPath,
        error: error instanceof Error ? error.message : String(error)
      });
    }
    try {
      clientSecretRotationStore?.synchronizeConfig(reloaded);
    } catch (error) {
      logger.error("config reloaded but client secret rotation synchronization failed", {
        configPath,
        error: error instanceof Error ? error.message : "unknown error"
      });
    }
    logger.info("config reloaded", {
      configPath,
      tenantCount: config.tenants.length,
      verbose: config.verbose
    });
  }, (error) => {
    // Invalid file changes are logged while the last known-good config remains active.
    logger.error("config reload failed; keeping last valid config", {
      configPath,
      error: error instanceof Error ? error.message : String(error)
    });
  });
}

const app = createApp({
  config: () => config,
  keys,
  logger,
  state,
  passwordStore,
  passkeyStore,
  mfaStore,
  adminToken,
  bootstrapSetupKey,
  rotationManagerId,
  rotationApiAllowlist,
  clientSecretRotationStore,
  sessionSecret,
  configPath,
  // Keeps the in-process config in sync when the admin UI writes a valid file.
  onConfigSaved: (saved) => {
    config = saved;
    try {
      logger.configure?.(saved.logging);
    } catch (error) {
      logger.error("logging configuration update failed; keeping the previous transport", {
        error: error instanceof Error ? error.message : String(error)
      });
    }
    try {
      clientSecretRotationStore?.synchronizeConfig(saved);
    } catch (error) {
      logger.error("client secret rotation config synchronization failed", {
        error: error instanceof Error ? error.message : "unknown error"
      });
    }
    startConfigWatcher();
  }
});

if (configFileExists) startConfigWatcher();

const port = Number(process.env.PORT ?? config.port);
const server = config.tls
  ? https.createServer(loadTlsOptions(config.tls, configPath), app)
  : app;

server.listen(port, () => {
  // Startup log includes all persistence paths operators may need to mount or inspect.
  logger.info("Azure OIDC mock listening", {
    baseUrl: config.baseUrl.replace(/\/$/, ""),
    port,
    protocol: config.tls ? "https" : "http",
    tenantCount: config.tenants.length,
    signingKeyPath,
    refreshTokenStorePath,
    passwdPath,
    passkeyStorePath,
    mfaStorePath,
    verbose: config.verbose
  });
  if (bootstrapSetupKey) {
    process.stdout.write(`\nInitial administrator setup key: ${bootstrapSetupKey}\nOpen ${config.baseUrl.replace(/\/$/, "")}/ in a browser to complete setup.\n\n`);
  }
});
