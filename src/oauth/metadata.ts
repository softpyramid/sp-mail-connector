export function buildProtectedResourceMetadata(publicUrl: URL): Record<string, unknown> {
  const resource = publicUrl.href.replace(/\/$/, "");
  return {
    resource,
    authorization_servers: [resource],
    bearer_methods_supported: ["header"],
    resource_documentation: new URL("/manage", publicUrl).href,
  };
}

export function buildAuthorizationServerMetadata(
  publicUrl: URL,
): Record<string, unknown> {
  const issuer = publicUrl.href.replace(/\/$/, "");
  return {
    issuer,
    authorization_endpoint: new URL("/oauth/authorize", publicUrl).href,
    token_endpoint: new URL("/oauth/token", publicUrl).href,
    registration_endpoint: new URL("/oauth/register", publicUrl).href,
    revocation_endpoint: new URL("/oauth/revoke", publicUrl).href,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none"],
    revocation_endpoint_auth_methods_supported: ["none"],
    scopes_supported: ["mail"],
  };
}
