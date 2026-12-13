"""mod_ai Airlock: outbound PII and inbound search protection (v0.3.5).

Future policy extensions (not implemented): passwords, JWTs, API keys.
"""

import logging
import math
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, StringConstraints

SEARXNG_URL = "http://searxng:8080/search"
ANALYZER_URL = "http://presidio-analyzer:3000/analyze"
ANONYMIZER_URL = "http://presidio-anonymizer:3000/anonymize"
GUARD_URL = "http://injection-guard:8080/scan"
POLICY_PATH = Path("/app/policy.yaml")
LOG = logging.getLogger("airlock")


def load_policy() -> dict:
    with POLICY_PATH.open(encoding="utf-8") as file:
        document = yaml.safe_load(file)
    if not isinstance(document, dict):
        raise ValueError("Invalid policy document")
    outbound = document.get("outbound")
    if not isinstance(outbound, dict):
        raise ValueError("Missing outbound policy")
    if outbound.get("enabled") is not True or outbound.get("fail_closed") is not True:
        raise ValueError("Outbound scanning and fail-closed must be enabled")
    entities = outbound.get("entities")
    if not isinstance(entities, dict) or not entities:
        raise ValueError("No entities configured")

    active = {}
    for name, settings in entities.items():
        if not isinstance(settings, dict):
            raise ValueError("Invalid entity settings")
        if settings.get("enabled") is not True:
            continue
        score = settings.get("min_score")
        if type(score) not in (int, float) or not 0 <= score <= 1:
            raise ValueError("Invalid entity score")
        active[name] = {"min_score": float(score)}
    if not active:
        raise ValueError("All entities disabled")
    return {
        "entities": active,
        "min_score": min(s["min_score"] for s in active.values()),
        "anonymizers": {
            name: {"type": "redact"}
            for name in active
        },
    }


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.policy = load_policy()
    app.state.presidio_client = httpx.AsyncClient(
        timeout=httpx.Timeout(5.0, connect=2.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        trust_env=False,
    )
    app.state.searxng_client = httpx.AsyncClient(
        timeout=httpx.Timeout(15.0, connect=5.0),
        limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
        trust_env=False,
    )
    app.state.guard_client = httpx.AsyncClient(
        timeout=httpx.Timeout(15.0, connect=2.0),
        limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
        trust_env=False,
    )
    try:
        yield
    finally:
        await app.state.presidio_client.aclose()
        await app.state.searxng_client.aclose()
        await app.state.guard_client.aclose()


app = FastAPI(
    title="mod_ai Airlock",
    version="0.3.5",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
    lifespan=lifespan,
)


class SearchRequest(BaseModel):
    query: Annotated[
        str,
        StringConstraints(
            strict=True,
            strip_whitespace=True,
            min_length=1,
            max_length=1000,
        ),
    ]
    count: int = Field(default=5, ge=1, le=5)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "airlock"}


def log_failure(stage: str, exc: Exception, started: float) -> None:
    # Never log request URLs, response bodies, queries, PII or exception text.
    status = exc.response.status_code if isinstance(exc, httpx.HTTPStatusError) else None
    LOG.warning(
        "dependency_failure stage=%s kind=%s status=%s duration_ms=%d",
        stage,
        type(exc).__name__,
        status if status is not None else "none",
        int((time.monotonic() - started) * 1000),
    )


def validate_detections(items: object, text: str, policy: dict) -> list[dict]:
    if not isinstance(items, list):
        raise ValueError("Invalid analyzer response")
    selected = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Invalid analyzer item")
        name = item.get("entity_type")
        if name not in policy["entities"]:
            continue
        start, end, score = item.get("start"), item.get("end"), item.get("score")
        if (
            type(start) is not int
            or type(end) is not int
            or type(score) not in (int, float)
            or not 0 <= start < end <= len(text)
            or not 0 <= score <= 1
        ):
            raise ValueError("Invalid analyzer offsets or score")
        if score >= policy["entities"][name]["min_score"]:
            selected.append(item)
    return selected


async def sanitize_query(client: httpx.AsyncClient, query: str, policy: dict) -> str:
    started = time.monotonic()
    try:
        response = await client.post(
            ANALYZER_URL,
            json={
                "text": query,
                "language": "en",
                "entities": list(policy["entities"]),
                "score_threshold": policy["min_score"],
            },
        )
        response.raise_for_status()
        detections = validate_detections(response.json(), query, policy)
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        log_failure("presidio_analyzer", exc, started)
        raise HTTPException(503, "Outbound privacy protection unavailable") from exc
    if not detections:
        return query
    started = time.monotonic()
    try:
        response = await client.post(
            ANONYMIZER_URL,
            json={
                "text": query,
                "analyzer_results": detections,
                "anonymizers": policy["anonymizers"],
            },
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("text"), str):
            raise ValueError("Invalid anonymizer response")
        sanitized = data["text"]
        return sanitized
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        log_failure("presidio_anonymizer", exc, started)
        raise HTTPException(503, "Outbound privacy protection unavailable") from exc


async def filter_inbound_results(client: httpx.AsyncClient, results: list[dict]) -> list[dict]:
    """Scan every returned title/snippet; reject incomplete or invalid verdicts."""
    if not results:
        return []
    items = [
        {"id": str(index), "text": result["title"] + "\n" + result["snippet"]}
        for index, result in enumerate(results)
    ]
    # Guard rejects empty text; never pass an unscanned result downstream.
    if any(not item["text"].strip() for item in items):
        raise HTTPException(503, "Inbound protection unavailable")
    started = time.monotonic()
    try:
        response = await client.post(GUARD_URL, json={"items": items})
        response.raise_for_status()
        body = response.json()
        if not isinstance(body, dict) or not isinstance(body.get("results"), list):
            raise ValueError("Invalid guard response")
        verdicts = body["results"]
        if len(verdicts) != len(results):
            raise ValueError("Incomplete guard response")
        decisions = {}
        expected_ids = {item["id"] for item in items}
        for verdict in verdicts:
            if not isinstance(verdict, dict):
                raise ValueError("Invalid guard verdict")
            item_id = verdict.get("id")
            score = verdict.get("score")
            chunks = verdict.get("chunks_scanned")
            if (
                type(item_id) is not str
                or item_id not in expected_ids
                or item_id in decisions
                or verdict.get("verdict") not in ("SAFE", "INJECTION")
                or type(score) not in (int, float)
                or not math.isfinite(score)
                or not 0 <= score <= 1
                or type(chunks) is not int
                or chunks < 1
            ):
                raise ValueError("Invalid guard verdict fields")
            decisions[item_id] = verdict["verdict"]
        return [result for index, result in enumerate(results)
                if decisions[str(index)] == "SAFE"]
    except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
        log_failure("injection_guard", exc, started)
        raise HTTPException(503, "Inbound protection unavailable") from exc


@app.post("/search")
async def search(payload: SearchRequest, request: Request):
    policy = request.app.state.policy
    sanitized = await sanitize_query(
        request.app.state.presidio_client, payload.query, policy
    )
    search_query = " ".join(sanitized.split())
    if not any(char.isalnum() for char in search_query):
        return []
    started = time.monotonic()
    try:
        response = await request.app.state.searxng_client.get(
            SEARXNG_URL, params={"q": search_query, "format": "json"}
        )
        response.raise_for_status()
        data = response.json()
        if not isinstance(data, dict) or not isinstance(data.get("results"), list):
            raise ValueError("Invalid search response")
    except (httpx.HTTPError, ValueError, TypeError) as exc:
        log_failure("searxng", exc, started)
        raise HTTPException(502, "Search backend unavailable") from exc
    results = []
    for item in data["results"]:
        if not isinstance(item, dict):
            continue
        link = item.get("url")
        if not isinstance(link, str) or not link:
            continue
        try:
            parsed = urlsplit(link)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                continue
        except ValueError:
            continue
        title = item.get("title")
        snippet = item.get("content")
        safe_title = (title if isinstance(title, str) else "")[:500]
        safe_snippet = (snippet if isinstance(snippet, str) else "")[:2000]
        if not (safe_title + safe_snippet).strip():
            continue
        results.append({
            "link": link,
            "title": safe_title,
            "snippet": safe_snippet,
        })
        if len(results) >= payload.count:
            break
    return await filter_inbound_results(request.app.state.guard_client, results)
