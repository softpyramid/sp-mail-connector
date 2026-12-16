import type { IncomingMessage, ServerResponse } from "node:http";
import type { AppConfig } from "../config/types.js";
import type { OperatorKeyMaterial } from "../crypto/keys.js";
import { deriveHmacKey } from "../crypto/keys.js";
import type { Db } from "../db/client.js";
import type { Logger } from "../logging/logger.js";
import { handleMcpRequest } from "../mcp/protected.js";
import {
  clientHasRedirectUri,
  getClient,
  registerClient,
} from "../oauth/clients.js";
import {
  AUTHORIZE_COOKIE_NAME,
  decodeAuthorizeSession,
  encodeAuthorizeSession,
} from "../oauth/authorize-session.js";
import {
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
} from "../oauth/metadata.js";
import {
  exchangeAuthorizationCode,
  refreshAccessToken,
  revokeToken,
} from "../oauth/tokens.js";
import { bearerWwwAuthenticate } from "../oauth/www-authenticate.js";
import {
  authorizeCookieHeader,
  handleConnectGet,
  handleConnectPost,
} from "../pages/connect.js";
import { handleManageGet, handleManagePost } from "../pages/manage.js";
import type {
  runConnectionTest,
  testImap,
  testSmtp,
} from "../mail/connection-test.js";
import { apiSecurityHeaders } from "../security/headers.js";
import { RateLimiter } from "../security/rate-limit.js";
import { createReadyChecker } from "../server/ready.js";
import {
  parseCookies,
  parseFormUrlEncoded,
  readBody,
  requestUrl,
  sendJson,
  sendRedirect,
} from "../util/http.js";

export type AppDeps = {
  config: AppConfig;
  keys: OperatorKeyMaterial;
  db: Db;
  log: Logger;
  dialect: "sqlite" | "postgres";
  keyLoaded: boolean;
  /**
   * @internal Test-only page probe overrides.
   */
  runConnectionTestFn?: typeof runConnectionTest;
  testImapFn?: typeof testImap;
  testSmtpFn?: typeof testSmtp;
};

function pathOnly(url: URL): string {
  return url.pathname.replace(/\/+$/, "") || "/";
}

export function createApp(deps: AppDeps): (req: IncomingMessage, res: ServerResponse) => void {
  const isReady = createReadyChecker({
    keyLoaded: deps.keyLoaded,
    db: deps.db,
    dialect: deps.dialect,
  });
  const setupLimiter = new RateLimiter(
    deps.config.setupAttemptsPerIp,
    deps.config.setupAttemptWindowMinutes * 60_000,
  );
  const pageDeps = {
    config: deps.config,
    keys: deps.keys,
    db: deps.db,
    log: deps.log,
    setupLimiter,
    ...(deps.runConnectionTestFn
      ? { runConnectionTestFn: deps.runConnectionTestFn }
      : {}),
    ...(deps.testImapFn ? { testImapFn: deps.testImapFn } : {}),
    ...(deps.testSmtpFn ? { testSmtpFn: deps.testSmtpFn } : {}),
  };
  const hmacKey = deriveHmacKey(deps.keys.primary);
  const secureCookies = deps.config.publicUrl.protocol === "https:";

  return (req, res) => {
    void (async () => {
      const url = requestUrl(req, deps.config.publicUrl);
      const path = pathOnly(url);
      const method = req.method ?? "GET";

      try {
        if (method === "GET" && path === "/healthz") {
          sendJson(res, 200, { ok: true });
          return;
        }
        if (method === "GET" && path === "/readyz") {
          const ready = await isReady();
          sendJson(res, ready ? 200 : 503, { ok: ready });
          return;
        }

        if (method === "GET" && path === "/.well-known/oauth-protected-resource") {
          sendJson(
            res,
            200,
            buildProtectedResourceMetadata(deps.config.publicUrl),
            apiSecurityHeaders(),
          );
          return;
        }
        if (method === "GET" && path === "/.well-known/oauth-authorization-server") {
          sendJson(
            res,
            200,
            buildAuthorizationServerMetadata(deps.config.publicUrl),
            apiSecurityHeaders(),
          );
          return;
        }

        if (method === "POST" && path === "/oauth/register") {
          let body: {
            client_name?: string;
            redirect_uris?: string[];
          };
          try {
            body = JSON.parse((await readBody(req)).toString("utf8")) as typeof body;
          } catch {
            sendJson(
              res,
              400,
              { error: "invalid_client_metadata" },
              apiSecurityHeaders(),
            );
            return;
          }
          try {
            const client = await registerClient(deps.db, {
              ...(body.client_name ? { client_name: body.client_name } : {}),
              redirect_uris: body.redirect_uris ?? [],
            });
            sendJson(
              res,
              201,
              {
                client_id: client.client_id,
                client_name: client.client_name,
                redirect_uris: client.redirect_uris,
                token_endpoint_auth_method: "none",
                grant_types: ["authorization_code", "refresh_token"],
                response_types: ["code"],
              },
              apiSecurityHeaders(),
            );
          } catch {
            sendJson(
              res,
              400,
              { error: "invalid_redirect_uri" },
              apiSecurityHeaders(),
            );
          }
          return;
        }

        if (method === "GET" && path === "/oauth/authorize") {
          const clientId = url.searchParams.get("client_id") ?? "";
          const redirectUri = url.searchParams.get("redirect_uri") ?? "";
          const responseType = url.searchParams.get("response_type") ?? "";
          const codeChallenge = url.searchParams.get("code_challenge") ?? "";
          const methodParam =
            url.searchParams.get("code_challenge_method") ?? "";
          const state = url.searchParams.get("state");
          const resource = url.searchParams.get("resource");

          const client = clientId ? await getClient(deps.db, clientId) : null;
          const valid =
            client &&
            responseType === "code" &&
            methodParam.toUpperCase() === "S256" &&
            Boolean(codeChallenge) &&
            clientHasRedirectUri(client, redirectUri);

          if (!valid) {
            await handleConnectGet(req, res, pageDeps, null);
            return;
          }

          const cookie = authorizeCookieHeader(
            encodeAuthorizeSession(hmacKey, {
              clientId,
              redirectUri,
              state,
              codeChallenge,
              codeChallengeMethod: "S256",
              resource,
            }),
            secureCookies,
          );
          sendRedirect(res, "/connect", 302, { "set-cookie": cookie });
          return;
        }

        if (method === "POST" && path === "/oauth/token") {
          const raw = (await readBody(req)).toString("utf8");
          const contentType = req.headers["content-type"] ?? "";
          const fields =
            contentType.includes("application/json")
              ? (JSON.parse(raw) as Record<string, string>)
              : parseFormUrlEncoded(raw);
          const grantType = fields.grant_type ?? "";
          const clientId = fields.client_id ?? "";
          try {
            if (grantType === "authorization_code") {
              if (
                fields.code_challenge_method &&
                fields.code_challenge_method.toUpperCase() !== "S256"
              ) {
                sendJson(
                  res,
                  400,
                  { error: "invalid_request", error_description: "PKCE S256 required" },
                  apiSecurityHeaders(),
                );
                return;
              }
              if (!fields.code_verifier) {
                sendJson(
                  res,
                  400,
                  { error: "invalid_request", error_description: "PKCE required" },
                  apiSecurityHeaders(),
                );
                return;
              }
              const tokens = await exchangeAuthorizationCode(
                deps.db,
                deps.keys,
                deps.config,
                {
                  clientId,
                  code: fields.code ?? "",
                  redirectUri: fields.redirect_uri ?? "",
                  codeVerifier: fields.code_verifier,
                  ...(fields.code_challenge_method
                    ? { codeChallengeMethod: fields.code_challenge_method }
                    : {}),
                },
              );
              sendJson(res, 200, tokens, apiSecurityHeaders());
              return;
            }
            if (grantType === "refresh_token") {
              const tokens = await refreshAccessToken(
                deps.db,
                deps.keys,
                deps.config,
                {
                  clientId,
                  refreshToken: fields.refresh_token ?? "",
                },
              );
              sendJson(res, 200, tokens, apiSecurityHeaders());
              return;
            }
            sendJson(
              res,
              400,
              { error: "unsupported_grant_type" },
              apiSecurityHeaders(),
            );
          } catch {
            sendJson(res, 400, { error: "invalid_grant" }, apiSecurityHeaders());
          }
          return;
        }

        if (method === "POST" && path === "/oauth/revoke") {
          const raw = (await readBody(req)).toString("utf8");
          const contentType = req.headers["content-type"] ?? "";
          const fields =
            contentType.includes("application/json")
              ? (JSON.parse(raw) as Record<string, string>)
              : parseFormUrlEncoded(raw);
          await revokeToken(deps.db, deps.keys, fields.token ?? "");
          res.writeHead(200, apiSecurityHeaders());
          res.end();
          return;
        }

        if (path === "/connect") {
          if (method === "GET") {
            const cookies = parseCookies(req.headers.cookie);
            const authz = decodeAuthorizeSession(
              hmacKey,
              cookies[AUTHORIZE_COOKIE_NAME],
            );
            await handleConnectGet(req, res, pageDeps, authz);
            return;
          }
          if (method === "POST") {
            await handleConnectPost(req, res, pageDeps);
            return;
          }
        }

        if (path === "/manage") {
          if (method === "GET") {
            await handleManageGet(req, res, pageDeps);
            return;
          }
          if (method === "POST") {
            await handleManagePost(req, res, pageDeps);
            return;
          }
        }

        if (path === "/mcp") {
          await handleMcpRequest(req, res, {
            config: deps.config,
            keys: deps.keys,
            db: deps.db,
            log: deps.log,
          });
          return;
        }

        // Unauthenticated hit on a protected-looking path.
        if (path.startsWith("/mcp") || path.startsWith("/api")) {
          sendJson(
            res,
            401,
            { error: "invalid_token" },
            {
              ...apiSecurityHeaders(),
              "www-authenticate": bearerWwwAuthenticate(deps.config.publicUrl),
            },
          );
          return;
        }

        sendJson(res, 404, { ok: false, error: "not_found" });
      } catch (error) {
        deps.log.error("request failed", {
          err: error instanceof Error ? error.message : "unknown",
          path,
        });
        if (!res.headersSent) {
          sendJson(res, 500, { ok: false, error: "internal_error" });
        }
      }
    })();
  };
}
