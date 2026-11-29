import MarkdownIt from "markdown-it";

/**
 * Markdown renderer for vulnerability bodies.
 * - Raw HTML is escaped, never passed through.
 * - Only absolute https: links survive; everything else renders as plain text.
 * - Images are disabled (no third-party requests, and the CSP blocks them anyway).
 */
const md = new MarkdownIt({ html: false, linkify: false, typographer: false });

md.disable(["image"]);
md.validateLink = (url: string) => isHttpsUrl(url);

const defaultLinkOpen =
  md.renderer.rules.link_open ?? ((tokens, idx, opts, _env, self) => self.renderToken(tokens, idx, opts));
md.renderer.rules.link_open = (tokens, idx, opts, env, self) => {
  tokens[idx]!.attrSet("rel", "noopener noreferrer nofollow");
  return defaultLinkOpen(tokens, idx, opts, env, self);
};

export function isHttpsUrl(url: string): boolean {
  try {
    return new URL(url.trim()).protocol === "https:";
  } catch {
    return false;
  }
}

export function renderMarkdown(src: string): string {
  return md.render(src);
}
