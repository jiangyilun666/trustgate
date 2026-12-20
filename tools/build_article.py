#!/usr/bin/env python3
"""Build _site/article.html from ARTICLE.md (tiny dependency-free Markdown subset)."""
from __future__ import annotations

import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "ARTICLE.md"
OUT = ROOT / "_site" / "article.html"


def inline(text: str) -> str:
    text = html.escape(text, quote=False)
    codes: list[str] = []

    def stash(m: re.Match[str]) -> str:
        codes.append("<code>" + m.group(1) + "</code>")
        return f"\x00{len(codes) - 1}\x00"

    text = re.sub(r"`([^`]+)`", stash, text)
    text = re.sub(r"!\[([^\]]*)\]\(([^)\s]+)\)", lambda m: f'<img src="{m.group(2)}" alt="{m.group(1)}" loading="lazy" />', text)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: f'<a href="{m.group(2)}" target="_blank" rel="noopener">{m.group(1)}</a>', text)
    text = re.sub(r"&lt;(https?://[^&\s<]+)&gt;", lambda m: f'<a href="{m.group(1)}" target="_blank" rel="noopener">{m.group(1)}</a>', text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", text)
    for i, c in enumerate(codes):
        text = text.replace(f"\x00{i}\x00", c)
    return text


def md_to_html(md: str) -> str:
    lines = md.splitlines()
    out: list[str] = []
    i, n = 0, len(lines)
    para: list[str] = []

    def flush() -> None:
        nonlocal para
        if para:
            out.append("<p>" + inline(" ".join(para)) + "</p>")
            para = []

    while i < n:
        s = lines[i].strip()
        if s.startswith("```"):
            flush(); i += 1
            buf: list[str] = []
            while i < n and not lines[i].strip().startswith("```"):
                buf.append(lines[i]); i += 1
            i += 1
            out.append('<pre class="art-code"><code>' + html.escape("\n".join(buf)) + "</code></pre>")
            continue
        if not s:
            flush(); i += 1; continue
        if s == "---":
            flush(); out.append("<hr />"); i += 1; continue
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            flush(); lvl = len(m.group(1))
            out.append(f"<h{lvl}>{inline(m.group(2))}</h{lvl}>"); i += 1; continue
        if s.startswith(">"):
            flush(); buf = []
            while i < n and lines[i].strip().startswith(">"):
                buf.append(re.sub(r"^\s*>\s?", "", lines[i])); i += 1
            out.append("<blockquote>" + md_to_html("\n".join(buf)) + "</blockquote>"); continue
        if s.startswith("|") and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|?\s*$", lines[i + 1]) and "-" in lines[i + 1]:
            flush()

            def cells(row: str) -> list[str]:
                return [c.strip() for c in row.strip().strip("|").split("|")]

            head = cells(lines[i]); i += 2
            rows: list[list[str]] = []
            while i < n and lines[i].strip().startswith("|"):
                rows.append(cells(lines[i])); i += 1
            t = '<div class="art-table"><table><thead><tr>' + "".join(f"<th>{inline(c)}</th>" for c in head) + "</tr></thead><tbody>"
            for r in rows:
                t += "<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>"
            out.append(t + "</tbody></table></div>"); continue
        if re.match(r"^\d+\.\s+", s):
            flush(); items: list[str] = []
            while i < n and re.match(r"^\d+\.\s+", lines[i].strip()):
                items.append(re.sub(r"^\d+\.\s+", "", lines[i].strip())); i += 1
            out.append("<ol>" + "".join(f"<li>{inline(x)}</li>" for x in items) + "</ol>"); continue
        if re.match(r"^[-*]\s+", s):
            flush(); items = []
            while i < n and re.match(r"^[-*]\s+", lines[i].strip()):
                items.append(re.sub(r"^[-*]\s+", "", lines[i].strip())); i += 1
            out.append("<ul>" + "".join(f"<li>{inline(x)}</li>" for x in items) + "</ul>"); continue
        para.append(s); i += 1
    flush()
    return "\n".join(out)


TEMPLATE = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>为什么 Agent 安全的下一个层，是"可重放的决策" — TrustGate 技术长文</title>
<meta name="description" content="日志是写日志的人说了算。TrustGate 把 MCP 工具调用的决定做成可离线重放、独立验证的签名证据：六层决定、审批绑定参数指纹、拦截不转发。" />
<meta name="theme-color" content="#040506" />
<link rel="canonical" href="https://aetherj.xin/trustgate/article.html" />
<meta property="og:url" content="https://aetherj.xin/trustgate/article.html" />
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect width='64' height='64' rx='14' fill='%23040506'/%3E%3Cpath d='M14 16h36v14c0 12-8 18-18 20-10-2-18-8-18-20z' fill='none' stroke='%239fe6ff' stroke-width='3'/%3E%3Cpath d='M22 32l7 7 13-15' fill='none' stroke='%238bffe0' stroke-width='3.4' stroke-linecap='round' stroke-linejoin='round'/%3E%3C/svg%3E" />
<link rel="stylesheet" href="style.css" />
</head>
<body class="article-page">
<a class="skip" href="#article">跳到正文</a>
<header class="top">
  <a class="brand" href="index.html"><i></i><span>TRUSTGATE</span><em>the MCP trust plane</em></a>
  <nav class="nav">
    <a href="index.html">Demo</a>
    <a href="index.html#replay">会话回放</a>
    <a href="index.html#verify">验证器</a>
    <a href="index.html#limits">诚实边界</a>
    <a href="article.html" aria-current="page">长文</a>
    <a class="gh" href="https://github.com/jiangyilun666/trustgate" target="_blank" rel="noopener">GitHub ↗</a>
  </nav>
</header>
<main class="art-wrap">
  <div class="art-back"><a href="index.html">← 回到在线 Demo</a><span>·</span><a href="https://github.com/jiangyilun666/trustgate" target="_blank" rel="noopener">仓库源码</a><span>·</span><a href="https://github.com/jiangyilun666/trustgate/blob/main/SPEC.md" target="_blank" rel="noopener">SPEC</a></div>
  <article id="article" class="art">
__CONTENT__
  </article>
  <div class="art-cta">
    <h3>别读结论。自己重放一遍。</h3>
    <p>在线 Demo 里点任意一种篡改：同一份验证器会立刻返回 REJECTED 与错误码；恢复原始证据则回到 VERIFIED。</p>
    <div class="hero-cta center">
      <a class="btn primary" href="index.html#verify">在浏览器里验证 →</a>
      <a class="btn" href="https://github.com/jiangyilun666/trustgate" target="_blank" rel="noopener">GitHub 仓库 ↗</a>
    </div>
  </div>
</main>
<footer class="foot">
  <div class="wrap foot-in">
    <div><b>TrustGate — the MCP trust plane</b><span>零运行时依赖 · stdio MCP gateway · 可重放证据 · MIT License</span></div>
    <div class="foot-links"><a href="index.html">在线 Demo</a><a href="https://github.com/jiangyilun666/trustgate" target="_blank" rel="noopener">仓库</a><a href="https://aetherj.xin/" target="_blank" rel="noopener">aetherj.xin</a></div>
    <div class="foot-credit">开发者 <b>Aether_J</b> · 抖音号 <b>78360838791</b> · GitHub <a href="https://github.com/jiangyilun666" target="_blank" rel="noopener">github.com/jiangyilun666</a></div>
  </div>
</footer>
</body>
</html>
"""


def main() -> int:
    body = md_to_html(SRC.read_text(encoding="utf-8"))
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(TEMPLATE.replace("__CONTENT__", body), encoding="utf-8", newline="\n")
    print("wrote", OUT.relative_to(ROOT))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
