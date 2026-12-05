from contextlib import asynccontextmanager
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, StringConstraints
from typing import Annotated

SEARXNG_URL = "http://searxng:8080/search"


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.http_client = httpx.AsyncClient(
        timeout=httpx.Timeout(15.0, connect=5.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        trust_env=False,
    )
    try:
        yield
    finally:
        await app.state.http_client.aclose()


app = FastAPI(
    title="mod_ai Airlock",
    version="0.2.0",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


class SearchRequest(BaseModel):
    query: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=1000)]
    count: int = Field(default=5, ge=1, le=5)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "airlock"}


@app.post("/search")
async def search(payload: SearchRequest, request: Request):
    try:
        response = await request.app.state.http_client.get(
            SEARXNG_URL,
            params={"q": payload.query, "format": "json"},
        )
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Search backend unavailable") from exc

    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise HTTPException(status_code=502, detail="Invalid search backend response")

    results = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue

        link = item.get("url")
        if not isinstance(link, str) or not link:
            continue
        parsed = urlsplit(link)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            continue

        title = item.get("title")
        snippet = item.get("content")
        results.append({
            "link": link,
            "title": (title if isinstance(title, str) else "")[:500],
            "snippet": (snippet if isinstance(snippet, str) else "")[:2000],
        })
        if len(results) >= payload.count:
            break

    return results
