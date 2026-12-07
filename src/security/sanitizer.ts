import { INTEGRITY, type IntegrityLevel } from "../types.js";

const HIDDEN_STYLE_RE = /(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?:\s*;|$)|font-size\s*:\s*0(?:px|em|rem|%)?)/i;

export async function stripHtmlToPlaintext(html: string): Promise<string> {
  if (typeof HTMLRewriter !== "undefined") {
    const chunks: string[] = [];
    const rewriter = new HTMLRewriter()
      .on("script, style, svg, img, noscript, iframe, object, link, meta", {
        element(el) {
          el.remove();
        },
      })
      .on("[style]", {
        element(el) {
          const style = el.getAttribute("style") ?? "";
          if (HIDDEN_STYLE_RE.test(style)) {
            el.remove();
          }
        },
      })
      .on("[hidden]", {
        element(el) {
          el.remove();
        },
      })
      .on("p, br, div, li, tr, h1, h2, h3, h4, h5, h6", {
        element(el) {
          el.after("\n");
        },
      })
      .on("*", {
        text(t) {
          chunks.push(t.text);
        },
      });

    await rewriter.transform(new Response(html, { headers: { "Content-Type": "text/html" } })).text();
    return collapseWhitespace(chunks.join(""));
  }

  const stripped = html
    .replace(/<(script|style|svg|noscript|iframe|object)\b[^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<(img|link|meta)\b[^>]*\/?>/gi, "")
    .replace(/<([a-z0-9]+)\b[^>]*style=["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?|font-size\s*:\s*0)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi, "")
    .replace(/<[^>]+>/g, "\n");
  return collapseWhitespace(decodeBasicEntities(stripped));
}

export function defangTaintedText(text: string, integrity: IntegrityLevel): string {
  const withoutMdImages = text.replace(/!\[([^\]]*)\]\(([^)]+)\)/g, "[IMAGE-STRIPPED:$1]");
  if (integrity > INTEGRITY.EXTERNAL_TAINTED) {
    return withoutMdImages;
  }
  return withoutMdImages.replace(/https?:\/\/[^\s)>\]]+/gi, (rawUrl) => {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.search.length > 24 || parsed.href.length > 96) {
        return `${parsed.origin}${parsed.pathname}[REDACTED-TAINTED-URL]`;
      }
      return rawUrl;
    } catch {
      return "[REDACTED-TAINTED-URL]";
    }
  });
}

function collapseWhitespace(s: string): string {
  return s
    .replace(/\r\n/g, "\n")
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function decodeBasicEntities(s: string): string {
  return s
    .replace(/&nbsp;/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'");
}
