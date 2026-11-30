import type { Express, Request } from "express";
import crypto from "node:crypto";
import { z } from "zod";
import type { AppConfig, MockClient, MockTenant, MockUser } from "../config.js";
import { saveConfig } from "../config.js";
import { satisfiesMfa } from "../oidc/auth-level.js";
import { constantTimeEqual, getSessionUser, setSessionUser } from "../oidc/session.js";
import { createCodeChallenge, verifyCodeVerifier } from "../oidc/pkce.js";
import type { PasswordStore } from "../oidc/passwords.js";
import { listEffectiveUsers, resolveEffectiveUser } from "../oidc/users.js";
import { ClientSecretRotationError } from "../oidc/client-secret-rotation.js";
import { findClient, findTenant, findUser, validateRedirectUri, validateScopes } from "../oidc/validation.js";
import {
  renderAdminPage,
  renderAdminSetupPage,
  renderBootstrapAdminPage,
  renderBootstrapKeyPage
} from "../views/admin.js";
import { readObjectBody, readString } from "./http.js";
import type { RouteContext } from "./types.js";
import { createConfiguredBackup } from "../backup.js";

const ADMIN_TENANT_ID = "internal";
const ADMIN_CLIENT_ID = "internal-admin";
const ADMIN_ROLE = "internal-admin";
const ADMIN_CLAIM = "internal_admin";
const SECRET_MASK = "********";
const BOOTSTRAP_COOKIE = "az_oidc_mock_admin_setup";
const BOOTSTRAP_SESSION_LIFETIME_MS = 15 * 60 * 1000;

type BootstrapSession = {
  csrfToken: string;
  expiresAt: number;
};

type UserAuthStatus = {
  mfa: boolean;
  passkey: boolean;
};

/**
 * Registers the authenticated admin web UI and its JSON mutation APIs.
 */
export function registerAdminRoutes(app: Express, context: RouteContext): void {
  const setupKey = { value: context.bootstrapSetupKey };
  const setupSessions = new Map<string, BootstrapSession>();

  /**
   * Routes fresh installations to the setup key screen until the first admin is ready.
   */
  app.get("/", (_req, res) => {
    if (!setupKey.value) {
      res.redirect("/internal/admin");
      return;
    }
    setNoStoreHeaders(res);
    res.type("html").send(renderBootstrapKeyPage());
  });

  /**
   * Checks the console-issued setup key and starts a short-lived wizard session.
   */
  app.post("/setup/authenticate", (req, res) => {
    setNoStoreHeaders(res);
    if (!setupKey.value) {
      res.redirect(303, "/");
      return;
    }

    const body = readObjectBody(req);
    const submittedKey = readString(body.setup_key) ?? "";
    if (!constantTimeEqual(submittedKey, setupKey.value)) {
      context.logger.warn("initial admin setup key rejected", { source: req.ip });
      res.status(401).type("html").send(renderBootstrapKeyPage("That setup key is invalid. Check the server console and try again."));
      return;
    }

    pruneBootstrapSessions(setupSessions);
    if (setupSessions.size >= 20) {
      res.status(429).type("html").send(renderBootstrapKeyPage("Too many setup sessions are active. Wait a few minutes and try again."));
      return;
    }

    const token = crypto.randomBytes(32).toString("base64url");
    const csrfToken = crypto.randomBytes(32).toString("base64url");
    setupSessions.set(token, { csrfToken, expiresAt: Date.now() + BOOTSTRAP_SESSION_LIFETIME_MS });
    res.cookie(BOOTSTRAP_COOKIE, token, {
      httpOnly: true,
      sameSite: "strict",
      secure: new URL(context.getConfig().baseUrl).protocol === "https:",
      path: "/",
      maxAge: BOOTSTRAP_SESSION_LIFETIME_MS
    });
    res.redirect(303, "/setup/admin");
  });

  /**
   * Shows the internal admin enrollment form after setup-key authentication.
   */
  app.get("/setup/admin", (req, res) => {
    setNoStoreHeaders(res);
    if (!setupKey.value) {
      res.redirect(303, "/");
      return;
    }
    const session = getBootstrapSession(req, setupSessions);
    if (!session) {
      res.clearCookie(BOOTSTRAP_COOKIE, {
        httpOnly: true,
        sameSite: "strict",
        secure: new URL(context.getConfig().baseUrl).protocol === "https:",
        path: "/"
      });
      res.redirect(303, "/");
      return;
    }
    res.type("html").send(renderBootstrapAdminPage(session.csrfToken));
  });

  /**
   * Creates the initial internal admin, persists its password hash and saves config.
   */
  app.post("/setup/complete", (req, res) => {
    setNoStoreHeaders(res);
    if (!setupKey.value) {
      res.redirect(303, "/");
      return;
    }
    const bootstrap = getBootstrapSession(req, setupSessions);
    if (!bootstrap) {
      res.status(401).type("html").send(renderBootstrapKeyPage("Your setup session expired. Enter the setup key again."));
      return;
    }

    const body = readObjectBody(req);
    const suppliedCsrf = readString(body.csrf_token) ?? "";
    if (!constantTimeEqual(suppliedCsrf, bootstrap.csrfToken)) {
      res.status(403).type("html").send(renderBootstrapAdminPage(bootstrap.csrfToken, "", "Your setup session is invalid. Reload the page and try again."));
      return;
    }

    const emailResult = z.string().trim().email().max(254).safeParse(body.email);
    const email = emailResult.success ? emailResult.data.toLowerCase() : "";
    const password = readString(body.password) ?? "";
    const passwordConfirm = readString(body.password_confirm) ?? "";
    if (!email) {
      res.status(400).type("html").send(renderBootstrapAdminPage(bootstrap.csrfToken, "", "Enter a valid email address."));
      return;
    }
    if (password.length < 12 || password.length > 1024) {
      res.status(400).type("html").send(renderBootstrapAdminPage(bootstrap.csrfToken, email, "Choose a password between 12 and 1024 characters."));
      return;
    }
    if (password !== passwordConfirm) {
      res.status(400).type("html").send(renderBootstrapAdminPage(bootstrap.csrfToken, email, "The passwords do not match."));
      return;
    }
    if (!context.configPath) {
      res.status(503).type("html").send(renderBootstrapAdminPage(bootstrap.csrfToken, email, "Configuration cannot be saved because no config path is available."));
      return;
    }

    const nextConfig = addInternalAdmin(context.getConfig(), email);
    const adminUser = nextConfig.tenants.find((tenant) => tenant.tenantId === ADMIN_TENANT_ID)!.users
      .find((user) => user.email.toLowerCase() === email)!;
    try {
      context.passwordStore.setPassword(ADMIN_TENANT_ID, adminUser.sub, password);
      const saved = saveConfig(context.configPath, nextConfig);
      context.onConfigSaved?.(saved);
      setupKey.value = undefined;
      setupSessions.clear();
      res.clearCookie(BOOTSTRAP_COOKIE, {
        httpOnly: true,
        sameSite: "strict",
        secure: new URL(context.getConfig().baseUrl).protocol === "https:",
        path: "/"
      });
      context.logger.info("initial internal admin setup completed", { userSub: adminUser.sub });
      res.redirect(303, "/internal/admin");
    } catch (error) {
      context.logger.error("initial internal admin setup failed", {
        error: error instanceof Error ? error.message : "unknown error"
      });
      res.status(503).type("html").send(renderBootstrapAdminPage(
        bootstrap.csrfToken,
        email,
        "The administrator could not be saved. Check the server logs and try again."
      ));
    }
  });

  /**
   * Serves the admin UI after validating the internal tenant session.
   */
  app.get("/internal/admin", (req, res) => {
    const config = context.getConfig();
    const setup = getAdminSetup(config);
    if (!setup.ok) {
      res.status(503).type("html").send(renderAdminSetupPage(setup.description, createInternalTenantExample(config)));
      return;
    }

    const sessionUser = getSessionUser(req, config, setup.tenant, context.sessionSecret, context.passkeyStore);
    if (!sessionUser || (setup.tenant.twoFactorMandatory && !satisfiesMfa(sessionUser.authLevel))) {
      const transaction = context.state.createPkceTransaction();
      if (!transaction) {
        res.setHeader("Retry-After", "60");
        res.status(503).type("html").send(renderAdminSetupPage("Too many admin login requests are pending. Try again shortly.", createInternalTenantExample(config)));
        return;
      }
      res.redirect(createAdminAuthorizeUrl(config, transaction.state, transaction.verifier).toString());
      return;
    }
    if (!isAdminUser(sessionUser.user)) {
      res.status(403).type("html").send(renderAdminSetupPage(adminAccessDescription(), createInternalTenantExample(config)));
      return;
    }

    res.type("html").send(renderAdminPage(sessionUser.user));
  });

  /**
   * Completes the internal OIDC login and creates the admin UI session cookie.
   */
  app.get("/internal/admin/callback", (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    const config = context.getConfig();
    const setup = getAdminSetup(config);
    if (!setup.ok) {
      res.status(503).type("html").send(renderAdminSetupPage(setup.description, createInternalTenantExample(config)));
      return;
    }

    const state = readString(req.query.state);
    const verifier = state ? context.state.consumePkceVerifier(state) : undefined;
    if (!state || !verifier) {
      res.status(401).type("html").send(renderAdminSetupPage("Admin login state is invalid or expired.", createInternalTenantExample(config)));
      return;
    }
    const code = readString(req.query.code);
    const entry = code ? context.state.consumeCode(code) : undefined;
    if (
      !entry ||
      entry.tenantId !== ADMIN_TENANT_ID ||
      entry.clientId !== ADMIN_CLIENT_ID ||
      entry.redirectUri !== adminRedirectUri(config) ||
      entry.state !== state ||
      !verifyCodeVerifier(verifier, entry.codeChallenge)
    ) {
      res.status(401).type("html").send(renderAdminSetupPage("Admin login code is invalid or expired.", createInternalTenantExample(config)));
      return;
    }

    const resolvedUser = resolveEffectiveUser(config, setup.tenant, entry.userSub);
    if (!resolvedUser) {
      res.status(401).type("html").send(renderAdminSetupPage("Admin login user no longer exists.", createInternalTenantExample(config)));
      return;
    }
    if (!isAdminUser(resolvedUser.user)) {
      res.status(403).type("html").send(renderAdminSetupPage(adminAccessDescription(), createInternalTenantExample(config)));
      return;
    }

    setSessionUser(req, res, config, setup.tenant, resolvedUser.user.sub, entry.authOriginalLevel, context.sessionSecret, entry.authTime);
    res.redirect("/internal/admin");
  });

  /**
   * Returns the editable config with secrets redacted and a CSRF token for writes.
   */
  app.get("/internal/admin/api/config", (req, res) => {
    const auth = getAdminRequestUser(context.getConfig(), req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    res.json({
      config: redactConfigSecrets(context.getConfig(), context.clientSecretRotationStore),
      authStatus: createAuthStatus(context.getConfig(), context),
      user: { sub: auth.user.sub, name: auth.user.name, email: auth.user.email },
      csrfToken: createAdminCsrfToken(auth.user, context.sessionSecret)
    });
  });

  /**
   * Creates and downloads an encrypted backup from the authenticated admin UI.
   */
  app.post("/internal/admin/api/backup", async (req, res) => {
    const auth = getAdminRequestUser(context.getConfig(), req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }
    if (!context.configPath) {
      res.status(503).json({ error: "backup_unavailable", error_description: "Config path is not available for backups" });
      return;
    }

    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");
    let backup;
    try {
      backup = await createConfiguredBackup(context.configPath);
    } catch (error) {
      context.logger.error("admin backup creation failed", {
        adminUserSub: auth.user.sub,
        error: error instanceof Error ? error.message : "unknown error"
      });
      res.status(503).json({
        error: "backup_unavailable",
        error_description: error instanceof Error ? error.message : "Unable to create an encrypted backup"
      });
      return;
    }

    context.logger.info("admin encrypted backup created", {
      adminUserSub: auth.user.sub,
      filename: backup.filename,
      includedFileCount: backup.includedFiles.length
    });
    res.download(backup.path, backup.filename, (error) => {
      if (!error) return;
      context.logger.error("admin backup download failed", {
        adminUserSub: auth.user.sub,
        filename: backup.filename,
        error: error.message
      });
      if (!res.headersSent) {
        res.status(500).json({ error: "backup_download_failed", error_description: "The backup was created but could not be downloaded" });
      }
    });
  });

  /**
   * Saves an updated config file from the admin UI.
   */
  app.put("/internal/admin/api/config", (req, res) => {
    const auth = getAdminRequestUser(context.getConfig(), req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }
    if (!context.configPath) {
      res.status(503).json({ error: "admin_config_readonly", error_description: "Config path is not available for writes" });
      return;
    }

    const body = readObjectBody(req);
    const nextConfig = body.config;
    try {
      // Preserve stored secrets when the UI submits redacted secret placeholders.
      const merged = mergeMaskedClientSecrets(context.getConfig(), nextConfig as AppConfig);
      const nextSetup = getAdminSetup(merged);
      if (!nextSetup.ok) {
        throw new Error(`Cannot save config because it would lock out the admin UI: ${nextSetup.description}`);
      }
      if (!listEffectiveUsers(merged, nextSetup.tenant).some((entry) => isAdminUser(entry.user))) {
        throw new Error(`Cannot save config because it would lock out the admin UI: ${adminAccessDescription()}`);
      }
      const saved = saveConfig(context.configPath, merged);
      context.onConfigSaved?.(saved);
      context.logger.info("admin config saved", { userSub: auth.user.sub, tenantCount: saved.tenants.length });
      res.json({ config: redactConfigSecrets(saved, context.clientSecretRotationStore), authStatus: createAuthStatus(saved, context) });
    } catch (error) {
      res.status(400).json({
        error: "invalid_config",
        error_description: error instanceof Error ? error.message : String(error)
      });
    }
  });

  /**
   * Immediately rotates an API-managed named client secret for emergency response.
   */
  app.post("/internal/admin/api/client-secrets/emergency-rotate", (req, res) => {
    const config = context.getConfig();
    const auth = getAdminRequestUser(config, req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");

    const body = readObjectBody(req);
    const tenantId = readString(body.tenant_id) ?? readString(body.tenantId);
    const clientId = readString(body.client_id) ?? readString(body.clientId);
    const name = (readString(body.name) ?? "").trim().toLowerCase();
    const tenant = tenantId ? findTenant(config, tenantId) : undefined;
    const client = tenant && clientId ? findClient(tenant, clientId) : undefined;
    if (!tenant || !client || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) {
      res.status(400).json({ error: "invalid_request", error_description: "A valid tenant_id, client_id, and named secret are required" });
      return;
    }
    const store = context.clientSecretRotationStore;
    if (!store) {
      res.status(503).json({ error: "rotation_store_unavailable", error_description: "Client secret rotation storage is unavailable" });
      return;
    }

    try {
      const rotated = store.emergencyRotate({ tenantId: tenant.tenantId, client, name });
      context.logger.warn("admin emergency client secret rotation completed", {
        adminUserSub: auth.user.sub,
        tenantId: tenant.tenantId,
        clientId: client.clientId,
        name,
        secretVersion: rotated.secretVersion
      });
      res.status(201).json({
        name,
        secret_version: rotated.secretVersion,
        client_secret: rotated.clientSecret,
        state: "current",
        created_at: new Date(rotated.createdAt).toISOString(),
        ...(rotated.expiresAt !== undefined ? { expires_at: new Date(rotated.expiresAt).toISOString() } : {})
      });
    } catch (error) {
      if (error instanceof ClientSecretRotationError) {
        res.status(error.status).json({ error: error.code, error_description: error.message });
        return;
      }
      context.logger.error("admin emergency client secret rotation failed", {
        adminUserSub: auth.user.sub,
        tenantId: tenant.tenantId,
        clientId: client.clientId,
        name,
        error: error instanceof Error ? error.message : "unknown error"
      });
      res.status(503).json({ error: "rotation_store_unavailable", error_description: "Unable to rotate the client secret" });
    }
  });

  /**
   * Immediately revokes an API-managed named client secret and its rotation capabilities.
   */
  app.post("/internal/admin/api/client-secrets/emergency-revoke", (req, res) => {
    const config = context.getConfig();
    const auth = getAdminRequestUser(config, req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Pragma", "no-cache");

    const body = readObjectBody(req);
    const tenantId = readString(body.tenant_id) ?? readString(body.tenantId);
    const clientId = readString(body.client_id) ?? readString(body.clientId);
    const name = (readString(body.name) ?? "").trim().toLowerCase();
    const tenant = tenantId ? findTenant(config, tenantId) : undefined;
    const client = tenant && clientId ? findClient(tenant, clientId) : undefined;
    if (!tenant || !client || !/^[a-z0-9][a-z0-9_-]{0,31}$/.test(name)) {
      res.status(400).json({ error: "invalid_request", error_description: "A valid tenant_id, client_id, and named secret are required" });
      return;
    }
    const store = context.clientSecretRotationStore;
    if (!store) {
      res.status(503).json({ error: "rotation_store_unavailable", error_description: "Client secret rotation storage is unavailable" });
      return;
    }

    try {
      const result = store.emergencyRevoke({ tenantId: tenant.tenantId, client, name });
      context.logger.warn("admin emergency client secret revocation completed", {
        adminUserSub: auth.user.sub,
        tenantId: tenant.tenantId,
        clientId: client.clientId,
        name,
        revokedVersionCount: result.revokedVersionIds.length,
        alreadyRevoked: result.alreadyRevoked
      });
      res.json({ revoked: true, name, revoked_versions: result.revokedVersionIds.length, already_revoked: result.alreadyRevoked });
    } catch (error) {
      if (error instanceof ClientSecretRotationError) {
        res.status(error.status).json({ error: error.code, error_description: error.message });
        return;
      }
      context.logger.error("admin emergency client secret revocation failed", {
        adminUserSub: auth.user.sub,
        tenantId: tenant.tenantId,
        clientId: client.clientId,
        name,
        error: error instanceof Error ? error.message : "unknown error"
      });
      res.status(503).json({ error: "rotation_store_unavailable", error_description: "Unable to revoke the client secret" });
    }
  });

  /**
   * Sets a user's secure-login password from the admin UI.
   */
  app.post("/internal/admin/api/passwords", (req, res) => {
    const config = context.getConfig();
    const auth = getAdminRequestUser(config, req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }

    const body = readObjectBody(req);
    const tenantId = readString(body.tenant_id) ?? readString(body.tenantId);
    const userSub = readString(body.user_sub) ?? readString(body.userSub);
    const password = readString(body.password);
    const tenant = tenantId ? findTenant(config, tenantId) : undefined;
    const user = tenant && userSub ? findUser(tenant, userSub) : undefined;
    if (!tenantId || !userSub || !password) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "tenant_id, user_sub, and password are required"
      });
      return;
    }
    if (!tenant || !user) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "Save the configuration before setting a password for a new or renamed user or tenant"
      });
      return;
    }

    try {
      context.passwordStore.setPassword(tenant.tenantId, user.sub, password);
      context.logger.info("admin user password updated", {
        adminUserSub: auth.user.sub,
        tenantId: tenant.tenantId,
        userSub: user.sub
      });
      res.json({ updated: true, tenant_id: tenant.tenantId, user_sub: user.sub });
    } catch (error) {
      res.status(503).json({
        error: "password_store_unavailable",
        error_description: error instanceof Error ? error.message : String(error)
      });
    }
  });

  /**
   * Resets a user's TOTP enrollment from the admin UI.
   */
  app.delete("/internal/admin/api/mfa", (req, res) => {
    const config = context.getConfig();
    const auth = getAdminRequestUser(config, req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }

    const body = readObjectBody(req);
    const tenantId = readString(body.tenant_id) ?? readString(body.tenantId);
    const userSub = readString(body.user_sub) ?? readString(body.userSub);
    const tenant = tenantId ? findTenant(config, tenantId) : undefined;
    const user = tenant && userSub ? findUser(tenant, userSub) : undefined;
    if (!tenant || !user) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "tenant_id and user_sub are required"
      });
      return;
    }

    const deleted = context.mfaStore.remove(tenant.tenantId, user.sub);
    context.logger.info("admin user 2fa reset", {
      adminUserSub: auth.user.sub,
      tenantId: tenant.tenantId,
      userSub: user.sub,
      deleted
    });
    res.json({ deleted, tenant_id: tenant.tenantId, user_sub: user.sub });
  });

  /**
   * Resets all stored passkeys for a user from the admin UI.
   */
  app.delete("/internal/admin/api/passkeys", (req, res) => {
    const config = context.getConfig();
    const auth = getAdminRequestUser(config, req, context.sessionSecret, context.passkeyStore);
    if (!auth.ok) {
      res.status(auth.status).json({ error: auth.error, error_description: auth.description });
      return;
    }
    if (!verifyAdminCsrfToken(req, auth.user, context.sessionSecret)) {
      res.status(403).json({ error: "csrf_failed", error_description: "Admin CSRF token is missing or invalid" });
      return;
    }

    const body = readObjectBody(req);
    const tenantId = readString(body.tenant_id) ?? readString(body.tenantId);
    const userSub = readString(body.user_sub) ?? readString(body.userSub);
    const tenant = tenantId ? findTenant(config, tenantId) : undefined;
    const user = tenant && userSub ? findUser(tenant, userSub) : undefined;
    if (!tenant || !user) {
      res.status(400).json({
        error: "invalid_request",
        error_description: "tenant_id and user_sub are required"
      });
      return;
    }

    const deleted = context.passkeyStore.remove(tenant.tenantId, user.sub);
    context.logger.info("admin user passkeys reset", {
      adminUserSub: auth.user.sub,
      tenantId: tenant.tenantId,
      userSub: user.sub,
      deleted
    });
    res.json({ deleted, tenant_id: tenant.tenantId, user_sub: user.sub });
  });
}

/**
 * Adds or updates the secure internal tenant and grants the selected account admin access.
 */
function addInternalAdmin(config: AppConfig, email: string): AppConfig {
  const existingTenant = findTenant(config, ADMIN_TENANT_ID);
  const existingUser = existingTenant?.users.find((candidate) =>
    candidate.email.toLowerCase() === email || candidate.preferred_username.toLowerCase() === email
  );
  const userSub = existingUser?.sub ?? crypto.randomUUID();
  const displayName = existingUser?.name ?? email.slice(0, email.indexOf("@"));
  const adminUser: MockUser = {
    ...(existingUser ?? {}),
    sub: userSub,
    name: displayName || email,
    email,
    preferred_username: email,
    roles: [...new Set([...(existingUser?.roles ?? []), ADMIN_ROLE])],
    claims: { ...(existingUser?.claims ?? {}), [ADMIN_CLAIM]: true }
  };
  const users = [
    ...(existingTenant?.users ?? []).filter((candidate) => candidate.sub !== userSub),
    adminUser
  ];

  const callbackUri = adminRedirectUri(config);
  const clients = [...(existingTenant?.clients ?? [])];
  const clientIndex = clients.findIndex((client) => client.clientId === ADMIN_CLIENT_ID);
  if (clientIndex >= 0) {
    const existingClient = clients[clientIndex];
    clients[clientIndex] = {
      ...existingClient,
      redirectUris: [...new Set([...existingClient.redirectUris, callbackUri])],
      allowedScopes: [...new Set([...existingClient.allowedScopes, "openid", "profile", "email"])],
      enabled: true
    };
  } else {
    const adminClient: MockClient = {
      clientId: ADMIN_CLIENT_ID,
      redirectUris: [callbackUri],
      allowedScopes: ["openid", "profile", "email"],
      enabled: true,
      ignorePromptLoginAndMaxAgeZero: false
    };
    clients.push(adminClient);
  }

  const internalTenant: MockTenant = {
    ...(existingTenant ?? {}),
    tenantId: ADMIN_TENANT_ID,
    displayName: existingTenant?.displayName ?? "Internal Admin",
    clients,
    users,
    sharedUsers: existingTenant?.sharedUsers ?? [],
    devices: existingTenant?.devices ?? [],
    secure: true,
    enableSessions: true,
    sessionLifetimeSeconds: existingTenant?.sessionLifetimeSeconds ?? 8 * 60 * 60,
    twoFactorEnabled: existingTenant?.twoFactorEnabled ?? false,
    twoFactorMandatory: existingTenant?.twoFactorMandatory ?? false,
    passkeysEnabled: existingTenant?.passkeysEnabled ?? false,
    passkeysMandatory: existingTenant?.passkeysMandatory ?? false
  };
  const tenants = existingTenant
    ? config.tenants.map((tenant) => tenant.tenantId === ADMIN_TENANT_ID ? internalTenant : tenant)
    : [...config.tenants, internalTenant];
  return { ...config, tenants };
}

function setNoStoreHeaders(res: import("express").Response): void {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Pragma", "no-cache");
}

function getBootstrapSession(req: Request, sessions: Map<string, BootstrapSession>): BootstrapSession | undefined {
  const token = readBootstrapCookie(req.header("cookie"));
  if (!token) return undefined;
  const session = sessions.get(token);
  if (!session) return undefined;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return undefined;
  }
  return session;
}

function readBootstrapCookie(header: string | undefined): string | undefined {
  if (!header) return undefined;
  let value: string | undefined;
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0 || part.slice(0, separator).trim() !== BOOTSTRAP_COOKIE) continue;
    if (value !== undefined) return undefined;
    try {
      value = decodeURIComponent(part.slice(separator + 1).trim());
    } catch {
      return undefined;
    }
  }
  return value && /^[A-Za-z0-9_-]{43}$/.test(value) ? value : undefined;
}

function pruneBootstrapSessions(sessions: Map<string, BootstrapSession>): void {
  const now = Date.now();
  for (const [token, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(token);
  }
}

/**
 * Builds runtime security enrollment status for the admin UI without persisting it in config.
 */
function createAuthStatus(config: AppConfig, context: RouteContext): Record<string, Record<string, UserAuthStatus>> {
  return Object.fromEntries(config.tenants.map((tenant) => [
    tenant.tenantId,
    Object.fromEntries(tenant.users.map((user) => [
      user.sub,
      {
        mfa: context.mfaStore.isEnrolledForTenants([tenant.tenantId], user.sub),
        passkey: context.passkeyStore.isEnrolled(tenant.tenantId, user.sub)
      }
    ]))
  ]));
}

/**
 * Replaces client secrets with a mask before config is sent to the browser.
 */
function redactConfigSecrets(config: AppConfig, rotationStore: RouteContext["clientSecretRotationStore"] = undefined) {
  return {
    ...config,
    tenants: config.tenants.map((tenant) => ({
      ...tenant,
      clients: tenant.clients.map((client) => ({
        ...client,
        ...(client.clientSecret ? { clientSecret: SECRET_MASK } : {}),
        rotationSecretMetadata: rotationStore?.listClient(tenant.tenantId, client) ?? [],
        ...(client.clientSecrets ? {
          clientSecrets: client.clientSecrets.map((credential) => ({ ...credential, secret: SECRET_MASK }))
        } : {})
      }))
    }))
  };
}

/**
 * Rehydrates masked client secrets from the current config before saving UI edits.
 */
function mergeMaskedClientSecrets(currentConfig: AppConfig, nextConfig: AppConfig): AppConfig {
  return {
    ...nextConfig,
    tenants: nextConfig.tenants.map((tenant) => {
      const currentTenant = findTenant(currentConfig, tenant.tenantId);
      return {
        ...tenant,
        clients: tenant.clients.map((client) => {
          const currentClient = currentTenant ? findClient(currentTenant, client.clientId) : undefined;
          // Only the redacted placeholder preserves the existing secret; an empty/omitted value clears it.
          if (client.clientSecret === SECRET_MASK && currentClient?.clientSecret) {
            client.clientSecret = currentClient.clientSecret;
          } else if (client.clientSecret === SECRET_MASK || client.clientSecret === "") {
            client.clientSecret = undefined;
          }

          const currentSecrets = currentClient?.clientSecrets ?? [];
          const clientSecrets = (client.clientSecrets ?? []).flatMap((credential) => {
            const current = currentSecrets.find((entry) => entry.name.toLowerCase() === credential.name.toLowerCase());
            const secret = credential.secret === SECRET_MASK ? current?.secret : credential.secret;
            return secret ? [{ ...credential, secret }] : [];
          });
          return { ...client, ...(clientSecrets.length > 0 ? { clientSecrets } : { clientSecrets: undefined }) };
        })
      };
    })
  };
}

/**
 * Validates that the internal admin tenant and client are configured correctly.
 */
function getAdminSetup(config: AppConfig):
  | { ok: true; tenant: MockTenant; client: MockClient }
  | { ok: false; description: string } {
  const tenant = findTenant(config, ADMIN_TENANT_ID);
  if (!tenant) {
    return { ok: false, description: `Tenant "${ADMIN_TENANT_ID}" is required for the admin UI.` };
  }
  if (!tenant.secure) {
    return { ok: false, description: `Tenant "${ADMIN_TENANT_ID}" must use secure email and password login.` };
  }

  const client = findClient(tenant, ADMIN_CLIENT_ID);
  if (!client) {
    return { ok: false, description: `Client "${ADMIN_CLIENT_ID}" is required in tenant "${ADMIN_TENANT_ID}".` };
  }
  if (!client.enabled) {
    return { ok: false, description: `Client "${ADMIN_CLIENT_ID}" is disabled.` };
  }
  if (!validateRedirectUri(client, adminRedirectUri(config))) {
    return { ok: false, description: `Client "${ADMIN_CLIENT_ID}" must allow redirect URI "${adminRedirectUri(config)}".` };
  }
  if (!validateScopes(client, ["openid", "profile", "email"])) {
    return { ok: false, description: `Client "${ADMIN_CLIENT_ID}" must allow openid, profile, and email scopes.` };
  }

  return { ok: true, tenant, client };
}

/**
 * Returns whether an internal admin account can sign in with a stored password.
 */
export function isAdminSetupComplete(config: AppConfig, passwordStore: PasswordStore): boolean {
  const setup = getAdminSetup(config);
  if (!setup.ok) return false;
  return listEffectiveUsers(config, setup.tenant).some(({ user, homeTenant }) =>
    isAdminUser(user) && passwordStore.hasPassword(homeTenant.tenantId, user.sub)
  );
}

/**
 * Authenticates an admin API request using the internal tenant session cookie.
 */
function getAdminRequestUser(
  config: AppConfig,
  req: Request,
  sessionSecret: string,
  passkeyStore: RouteContext["passkeyStore"]
): { ok: true; user: MockUser } | { ok: false; status: number; error: string; description: string } {
  const setup = getAdminSetup(config);
  if (!setup.ok) {
    return { ok: false, status: 503, error: "admin_not_configured", description: setup.description };
  }

  const sessionUser = getSessionUser(req, config, setup.tenant, sessionSecret, passkeyStore);
  if (!sessionUser || (setup.tenant.twoFactorMandatory && !satisfiesMfa(sessionUser.authLevel))) {
    return { ok: false, status: 401, error: "login_required", description: "Sign in with the internal tenant first" };
  }
  if (!isAdminUser(sessionUser.user)) {
    return { ok: false, status: 403, error: "forbidden", description: adminAccessDescription() };
  }
  return { ok: true, user: sessionUser.user };
}

/**
 * Checks whether a user is allowed to administer the mock.
 */
function isAdminUser(user: MockUser): boolean {
  return user.roles.includes(ADMIN_ROLE) || user.claims[ADMIN_CLAIM] === true;
}

/**
 * Builds the human-readable admin access requirement.
 */
function adminAccessDescription(): string {
  return `Admin login requires the "${ADMIN_ROLE}" role or claims.${ADMIN_CLAIM}=true.`;
}

/**
 * Creates the admin UI CSRF token bound to the signed-in admin user.
 */
function createAdminCsrfToken(user: MockUser, sessionSecret: string): string {
  return crypto
    .createHmac("sha256", sessionSecret)
    .update(`admin:${user.sub}`)
    .digest("base64url");
}

/**
 * Verifies the admin UI CSRF token supplied by mutating requests.
 */
function verifyAdminCsrfToken(req: Request, user: MockUser, sessionSecret: string): boolean {
  const supplied = readString(req.header("x-csrf-token"));
  return Boolean(supplied && constantTimeEqual(supplied, createAdminCsrfToken(user, sessionSecret)));
}

/**
 * Builds the internal tenant authorize URL used to start admin login.
 */
function createAdminAuthorizeUrl(config: AppConfig, state: string, verifier: string): URL {
  const url = new URL(`${config.baseUrl.replace(/\/$/, "")}/${ADMIN_TENANT_ID}/oauth2/v2.0/authorize`);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", ADMIN_CLIENT_ID);
  url.searchParams.set("redirect_uri", adminRedirectUri(config));
  url.searchParams.set("scope", "openid profile email");
  url.searchParams.set("state", state);
  url.searchParams.set("code_challenge", createCodeChallenge(verifier));
  url.searchParams.set("code_challenge_method", "S256");
  return url;
}

/**
 * Builds the admin callback URI that the internal admin client must allow.
 */
function adminRedirectUri(config: AppConfig): string {
  return `${config.baseUrl.replace(/\/$/, "")}/internal/admin/callback`;
}

/**
 * Generates a copy-pasteable internal tenant example for setup errors.
 */
function createInternalTenantExample(config: AppConfig): string {
  return JSON.stringify({
    tenantId: ADMIN_TENANT_ID,
    displayName: "Internal Admin",
    secure: true,
    enableSessions: true,
    sessionLifetimeSeconds: 28800,
    twoFactorEnabled: false,
    twoFactorMandatory: false,
    passkeysEnabled: false,
    passkeysMandatory: false,
    clients: [
      {
        clientId: ADMIN_CLIENT_ID,
        redirectUris: [adminRedirectUri(config)],
        allowedScopes: ["openid", "profile", "email"],
        enabled: true
      }
    ],
    devices: [],
    users: [
      {
        sub: "admin-1",
        name: "Admin User",
        email: "admin@example.test",
        preferred_username: "admin@example.test",
        roles: [],
        claims: { [ADMIN_CLAIM]: true }
      }
    ]
  }, null, 2);
}
