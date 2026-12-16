import type { IncomingMessage, ServerResponse } from "node:http";
import type { AppConfig } from "../config/types.js";
import { getConnection } from "../connections/store.js";
import type { OperatorKeyMaterial } from "../crypto/keys.js";
import type { Db } from "../db/client.js";
import type { Logger } from "../logging/logger.js";
import {
  type AccessTokenInfo,
  verifyAccessToken,
} from "../oauth/tokens.js";
import { bearerWwwAuthenticate } from "../oauth/www-authenticate.js";
import { apiSecurityHeaders } from "../security/headers.js";
import { readBody, sendJson } from "../util/http.js";

export type McpDeps = {
  config: AppConfig;
  keys: OperatorKeyMaterial;
  db: Db;
  log: Logger;
};

export class ConnectionScopeError extends Error {
  readonly code = "CONNECTION_SCOPE" as const;
  constructor(message = "Cross-connection access refused.") {
    super(message);
    this.name = "ConnectionScopeError";
  }
}

/**
 * Every tool resolves the connection only from the token (AC-2.2).
 * Passing a foreign connection_id is refused.
 */
export function assertConnectionScope(
  auth: AccessTokenInfo,
  requestedConnectionId: string | undefined,
): void {
  if (
    requestedConnectionId !== undefined &&
    requestedConnectionId !== auth.connectionId
  ) {
    throw new ConnectionScopeError();
  }
}

function unauthorized(res: ServerResponse, publicUrl: URL): void {
  sendJson(
    res,
    401,
    { error: "invalid_token", error_description: "Authentication required." },
    {
      ...apiSecurityHeaders(),
      "www-authenticate": bearerWwwAuthenticate(publicUrl),
    },
  );
}

async function requireAuth(
  req: IncomingMessage,
  res: ServerResponse,
  deps: McpDeps,
): Promise<AccessTokenInfo | null> {
  const header = req.headers.authorization;
  if (!header || !header.toLowerCase().startsWith("bearer ")) {
    unauthorized(res, deps.config.publicUrl);
    return null;
  }
  const token = header.slice("bearer ".length).trim();
  if (!token) {
    unauthorized(res, deps.config.publicUrl);
    return null;
  }
  const auth = await verifyAccessToken(deps.db, deps.keys, token);
  if (!auth) {
    unauthorized(res, deps.config.publicUrl);
    return null;
  }
  return auth;
}

type JsonRpc = {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
};

function rpcResult(
  id: string | number | null | undefined,
  result: unknown,
): Record<string, unknown> {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function rpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
  data?: unknown,
): Record<string, unknown> {
  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: { code, message, data },
  };
}

async function handleToolCall(
  deps: McpDeps,
  auth: AccessTokenInfo,
  name: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  assertConnectionScope(
    auth,
    typeof args.connection_id === "string" ? args.connection_id : undefined,
  );

  const connection = await getConnection(deps.db, auth.connectionId);
  if (!connection) {
    throw new ConnectionScopeError("Connection no longer exists.");
  }

  if (connection.status === "needs_reconnect") {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({
            error: "RECONNECT_REQUIRED",
            message: "please reconnect",
            manage_url: new URL("/manage", deps.config.publicUrl).href,
          }),
        },
      ],
      isError: true,
    };
  }

  switch (name) {
    case "mail_connection_info":
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              mailbox_address: connection.mailbox_address,
              imap_host: connection.imap_host,
              imap_port: connection.imap_port,
              imap_security: connection.imap_security,
              smtp_host: connection.smtp_host,
              smtp_port: connection.smtp_port,
              smtp_security: connection.smtp_security,
              status: connection.status,
            }),
          },
        ],
      };
    case "mail_search":
    case "mail_read_message":
    case "mail_send_draft":
      // Slice B stubs: prove connection scoping before Slice C tools land.
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              error: "not_implemented",
              tool: name,
              connection_id: auth.connectionId,
            }),
          },
        ],
      };
    default:
      return {
        content: [{ type: "text", text: `Unknown tool: ${name}` }],
        isError: true,
      };
  }
}

export async function handleMcpRequest(
  req: IncomingMessage,
  res: ServerResponse,
  deps: McpDeps,
): Promise<void> {
  if (req.method === "GET" || req.method === "DELETE") {
    // Unauthenticated probes must 401 and touch no mailbox (AC-3.1).
    const auth = await requireAuth(req, res, deps);
    if (!auth) return;
    sendJson(res, 405, { error: "method_not_allowed" }, apiSecurityHeaders());
    return;
  }

  if (req.method !== "POST") {
    sendJson(res, 405, { error: "method_not_allowed" }, apiSecurityHeaders());
    return;
  }

  const auth = await requireAuth(req, res, deps);
  if (!auth) return;

  let body: JsonRpc;
  try {
    body = JSON.parse((await readBody(req)).toString("utf8")) as JsonRpc;
  } catch {
    sendJson(
      res,
      400,
      rpcError(null, -32700, "Parse error"),
      apiSecurityHeaders(),
    );
    return;
  }

  const method = body.method ?? "";
  try {
    if (method === "initialize") {
      sendJson(
        res,
        200,
        rpcResult(body.id, {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: {
            name: "sp-mail-connector",
            version: "0.1.0",
          },
        }),
        apiSecurityHeaders(),
      );
      return;
    }
    if (method === "notifications/initialized") {
      res.writeHead(202, apiSecurityHeaders());
      res.end();
      return;
    }
    if (method === "tools/list") {
      sendJson(
        res,
        200,
        rpcResult(body.id, {
          tools: [
            {
              name: "mail_connection_info",
              description:
                "Returns mailbox address, hosts, security, and status for the authenticated connection. Never returns passwords.",
              inputSchema: { type: "object", properties: {} },
              annotations: { readOnlyHint: true },
            },
            {
              name: "mail_search",
              description:
                "Search mail (Slice C). Connection is taken only from the access token.",
              inputSchema: { type: "object", properties: {} },
              annotations: { readOnlyHint: true },
            },
            {
              name: "mail_read_message",
              description:
                "Read a message (Slice C). Connection is taken only from the access token.",
              inputSchema: { type: "object", properties: {} },
              annotations: { readOnlyHint: true },
            },
            {
              name: "mail_send_draft",
              description:
                "Send a draft (Slice C). Connection is taken only from the access token.",
              inputSchema: { type: "object", properties: {} },
              annotations: { destructiveHint: true, openWorldHint: true },
            },
          ],
        }),
        apiSecurityHeaders(),
      );
      return;
    }
    if (method === "tools/call") {
      const params = body.params ?? {};
      const name = typeof params.name === "string" ? params.name : "";
      const args =
        params.arguments && typeof params.arguments === "object"
          ? (params.arguments as Record<string, unknown>)
          : {};
      const result = await handleToolCall(deps, auth, name, args);
      sendJson(res, 200, rpcResult(body.id, result), apiSecurityHeaders());
      return;
    }

    sendJson(
      res,
      200,
      rpcError(body.id, -32601, `Method not found: ${method}`),
      apiSecurityHeaders(),
    );
  } catch (error) {
    if (error instanceof ConnectionScopeError) {
      sendJson(
        res,
        200,
        rpcResult(body.id, {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                error: "CONNECTION_SCOPE",
                message: error.message,
              }),
            },
          ],
          isError: true,
        }),
        apiSecurityHeaders(),
      );
      return;
    }
    deps.log.error("mcp handler error", {
      err: error instanceof Error ? error.message : "unknown",
    });
    sendJson(
      res,
      200,
      rpcError(body.id, -32603, "Internal error"),
      apiSecurityHeaders(),
    );
  }
}
