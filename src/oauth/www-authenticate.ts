export function protectedResourceMetadataUrl(publicUrl: URL): string {
  return new URL("/.well-known/oauth-protected-resource", publicUrl).href;
}

export function bearerWwwAuthenticate(publicUrl: URL, extra = ""): string {
  const metadata = protectedResourceMetadataUrl(publicUrl);
  const base = `Bearer resource_metadata="${metadata}"`;
  return extra ? `${base}, ${extra}` : base;
}
