"""Retrieval: BM25 keyword ranking (default) with an optional semantic re-ranker.

* BM25 (Okapi, k1=1.5, b=0.75) over chunk tokens - stdlib only, deterministic.
* Semantic re-ranking is optional: pass an ``embed`` function (text -> vector). The
  provided ``ollama_embedder`` uses a local Ollama embedding model when configured
  (AUTOREDBLUE_EMBEDDINGS=ollama). Scores are combined as 0.5*BM25(normalised) +
  0.5*cosine. Without an embedder, retrieval is purely lexical and labelled so.
"""

from __future__ import annotations

from collections import Counter
import json
import math
import re
from typing import Any, Callable

_TOKEN = re.compile(r"[\w'-]+")
STOPWORDS = frozenset("a an and are as at be by for from has have in is it its of on or that the this to was were "
                      "will with what which who how why when where does do did can could should would about".split())


def tokens(text: str) -> list[str]:
    return [t for t in _TOKEN.findall((text or "").lower()) if t not in STOPWORDS]


def bm25_scores(query: str, docs: list[str], k1: float = 1.5, b: float = 0.75) -> list[float]:
    q = tokens(query)
    toks = [tokens(d) for d in docs]
    n = len(docs)
    if not n or not q:
        return [0.0] * n
    avgdl = sum(len(t) for t in toks) / n or 1.0
    df = Counter(term for t in toks for term in set(t))
    scores = []
    for t in toks:
        tf = Counter(t)
        dl = len(t) or 1
        s = 0.0
        for term in q:
            if term not in tf:
                continue
            idf = math.log(1 + (n - df[term] + 0.5) / (df[term] + 0.5))
            s += idf * tf[term] * (k1 + 1) / (tf[term] + k1 * (1 - b + b * dl / avgdl))
        scores.append(s)
    return scores


def _cos(a: list[float], b: list[float]) -> float:
    num = sum(x * y for x, y in zip(a, b))
    den = math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))
    return num / den if den else 0.0


def rank(query: str, chunks: list[dict[str, Any]], limit: int = 5,
         embed: Callable[[str], list[float]] | None = None) -> list[dict[str, Any]]:
    texts = [c["text"] for c in chunks]
    lex = bm25_scores(query, texts)
    top = max(lex) if lex else 0.0
    method = "bm25"
    combined = [s / top if top else 0.0 for s in lex]
    if embed is not None and chunks:
        try:
            qv = embed(query)
            sem = [_cos(qv, embed(t)) for t in texts]
            combined = [0.5 * l + 0.5 * s for l, s in zip(combined, sem)]
            method = "bm25+embedding"
        except Exception:
            method = "bm25 (embedding unavailable)"
    out = []
    for c, score, l in zip(chunks, combined, lex):
        if score > 0 or (method.startswith("bm25+") and l > 0):
            out.append({**c, "score": round(score, 4), "bm25": round(l, 4), "retrieval": method})
    out.sort(key=lambda x: (-x["score"], x["chunk_id"]))
    return out[:max(1, min(int(limit), 20))]


def ollama_embedder(base_url: str, model: str = "nomic-embed-text", timeout: float = 20.0) -> Callable[[str], list[float]]:
    import urllib.request

    def embed(text: str) -> list[float]:
        req = urllib.request.Request(base_url.rstrip("/") + "/api/embeddings",
                                     data=json.dumps({"model": model, "prompt": text[:4000]}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())["embedding"]
    return embed
