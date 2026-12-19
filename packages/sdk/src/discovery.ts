export interface DocumentDiscoveryResult {
  manifestUrl: string | null;
  agentCardUrl: string | null;
}

export function discoverFromDocument(doc: Document, baseUrl: string): DocumentDiscoveryResult {
  const manifestLink = doc.querySelector<HTMLLinkElement>('link[rel="agent-manifest"]');
  const cardMeta = doc.querySelector<HTMLMetaElement>('meta[name="agent-card"]');
  return {
    manifestUrl: manifestLink?.getAttribute("href")
      ? new URL(manifestLink.getAttribute("href")!, baseUrl).href
      : null,
    agentCardUrl: cardMeta?.getAttribute("content")
      ? new URL(cardMeta.getAttribute("content")!, baseUrl).href
      : null,
  };
}
