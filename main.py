import asyncio
import hashlib
import json
import logging
import math
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

import httpx
import yaml
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, StringConstraints
from starlette.requests import ClientDisconnect

from https_fetcher import FetchRejected, fetch_https
from text_extractor import extract_text

SEARXNG_URL = "http://searxng:8080/search"
ANALYZER_URL = "http://presidio-analyzer:3000/analyze"
ANONYMIZER_URL = "http://presidio-anonymizer:3000/anonymize"
GUARD_URL = "http://injection-guard:8080/scan"
POLICY_PATH = Path("/app/policy.yaml")
LOG = logging.getLogger("airlock")

LOAD_MAX_REQUEST_BYTES = 256 * 1024
LOAD_MAX_GUARD_BYTES = 64 * 1024
LOAD_BODY_TIMEOUT = 10.0
LOAD_MAX_URLS = 5
LOAD_MAX_TEXT_CHARS = 12000
LOAD_MAX_ACTIVE_REQUESTS = 2  # Interim per-worker limit; not Guard priority.
LOAD_MAX_FETCHES = 3
LOAD_DEFAULT_GUARD_TIMEOUT = 65.0
_BEARER_TOKEN = re.compile(rb"[A-Za-z0-9._~+/-]+=*")
_SURROGATE = re.compile(r"[\ud800-\udfff]")


def configured_load_token_digest() -> bytes | None:
    token = os.environ.get("AIRLOCK_LOAD_TOKEN", "").encode("utf-8", "surrogateescape")
    if _BEARER_TOKEN.fullmatch(token) is None:
        return None
    return hashlib.sha256(token).digest()


def configured_load_guard_timeout() -> float | None:
    try:
        seconds = float(os.environ.get(
            "AIRLOCK_LOAD_GUARD_TIMEOUT_SECONDS", str(LOAD_DEFAULT_GUARD_TIMEOUT)
        ))
    except ValueError:
        return None
    return seconds if 0 < seconds <= 120 else None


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
        app.state.load_token_digest = configured_load_token_digest()
        app.state.load_guard_timeout = configured_load_guard_timeout()
        app.state.load_active_requests = 0
        app.state.load_fetch_slots = asyncio.Semaphore(LOAD_MAX_FETCHES)
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(
                app.state.load_guard_timeout or LOAD_DEFAULT_GUARD_TIMEOUT,
                connect=2.0,
            ),
            limits=httpx.Limits(
                max_connections=LOAD_MAX_ACTIVE_REQUESTS,
                max_keepalive_connections=LOAD_MAX_ACTIVE_REQUESTS,
            ),
            trust_env=False,
            follow_redirects=False,
            headers={"Accept-Encoding": "identity"},
        ) as load_guard_client:
            app.state.load_guard_client = load_guard_client
            yield
    finally:
        await app.state.presidio_client.aclose()
        await app.state.searxng_client.aclose()
        await app.state.guard_client.aclose()


app = FastAPI(
    title="mod_ai Airlock",
    version="0.3.5+load",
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


def authenticate_load(request: Request, expected_digest: bytes | None) -> None:
    if expected_digest is None:
        raise HTTPException(503, "Load authentication unavailable")
    values = [value for name, value in request.scope["headers"]
              if name.lower() == b"authorization"]
    if len(values) == 1:
        scheme, sep, token = values[0].partition(b" ")
        if sep and scheme.lower() == b"bearer":
            supplied_digest = hashlib.sha256(token.lstrip(b" ")).digest()
            if secrets.compare_digest(supplied_digest, expected_digest):
                return
    raise HTTPException(401, "Unauthorized", headers={"WWW-Authenticate": "Bearer"})


def _unique_json_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON key")
        result[key] = value
    return result


def _reject_json_constant(_value: str) -> None:
    raise ValueError("Invalid JSON constant")


def _load_json(data: bytearray) -> object:
    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=_unique_json_keys,
        parse_constant=_reject_json_constant,
    )


async def read_load_urls(request: Request) -> list[str]:
    length = request.headers.get("content-length", "").lstrip("0")
    max_length = str(LOAD_MAX_REQUEST_BYTES)
    if length.isascii() and length.isdecimal() and (
        len(length) > len(max_length) or (
            len(length) == len(max_length) and length > max_length
        )
    ):
        raise HTTPException(413, "Request body too large")

    body = bytearray()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + LOAD_BODY_TIMEOUT
    try:
        async with asyncio.timeout_at(deadline):
            async for chunk in request.stream():
                if len(chunk) > LOAD_MAX_REQUEST_BYTES - len(body):
                    raise HTTPException(413, "Request body too large")
                body.extend(chunk)
            if loop.time() >= deadline:
                raise TimeoutError
    except TimeoutError:
        raise HTTPException(408, "Request body timed out") from None
    except ClientDisconnect:
        raise HTTPException(400, "Request body incomplete") from None

    try:
        payload = _load_json(body)
    except (ValueError, RecursionError):
        raise HTTPException(422, "Expected an object with 1 to 5 URL strings") from None
    urls = payload.get("urls") if isinstance(payload, dict) and len(payload) == 1 else None
    if (not isinstance(urls, list) or not 1 <= len(urls) <= LOAD_MAX_URLS
            or any(not isinstance(url, str) for url in urls)):
        raise HTTPException(422, "Expected an object with 1 to 5 URL strings")
    return urls


async def load_candidate(url: str, slots: asyncio.Semaphore) -> str | None:
    if url[:8].lower() != "https://" or _SURROGATE.search(url):
        return None
    async with slots:
        try:
            text = extract_text(await fetch_https(url))
        except FetchRejected:
            return None
    if not isinstance(text, str):
        raise TypeError("Invalid extractor result")
    if len(text) > LOAD_MAX_TEXT_CHARS or not text.strip() or _SURROGATE.search(text):
        return None
    return text


def validate_load_verdicts(body: object, expected_ids: set[str]) -> set[str]:
    results = body.get("results") if isinstance(body, dict) else None
    if not isinstance(results, list) or len(results) != len(expected_ids):
        raise ValueError("Incomplete Guard response")
    seen = set()
    safe_ids = set()
    for item in results:
        if not isinstance(item, dict):
            raise ValueError("Invalid Guard result")
        item_id = item.get("id")
        verdict = item.get("verdict")
        score = item.get("score")
        chunks = item.get("chunks_scanned")
        # The range check rejects nonfinite floats without coercing large integers.
        if (
            type(item_id) is not str or item_id not in expected_ids or item_id in seen
            or verdict not in ("SAFE", "INJECTION")
            or type(score) not in (int, float) or not 0 <= score <= 1
            or type(chunks) is not int or chunks < 1
        ):
            raise ValueError("Invalid Guard verdict fields")
        seen.add(item_id)
        if verdict == "SAFE":
            safe_ids.add(item_id)
    return safe_ids


async def scan_load_candidates(
    client: httpx.AsyncClient, candidates: list[tuple[str, str]], timeout: float
) -> set[str]:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    safe_ids = set()
    try:
        async with asyncio.timeout_at(deadline) as budget:
            for index, (_, text) in enumerate(candidates):
                if loop.time() >= deadline:
                    raise TimeoutError
                item = {"id": str(index), "text": text}
                started = loop.time()
                status = None
                outcome = "invalid_response"
                try:
                    body = bytearray()
                    async with client.stream(
                        "POST", GUARD_URL, json={"items": [item]}
                    ) as response:
                        status = response.status_code
                        response.raise_for_status()
                        encoding = response.headers.get("content-encoding", "identity")
                        if encoding.lower() != "identity":
                            raise ValueError("Unsupported Guard encoding")
                        async for chunk in response.aiter_bytes():
                            if len(chunk) > LOAD_MAX_GUARD_BYTES - len(body):
                                raise ValueError("Guard response too large")
                            body.extend(chunk)
                    safe_ids.update(validate_load_verdicts(_load_json(body), {item["id"]}))
                    # Synchronous validation may finish past the deadline without yielding.
                    if loop.time() >= deadline:
                        raise TimeoutError
                    outcome = "success"
                except TimeoutError:
                    outcome = "deadline"
                    raise
                except asyncio.CancelledError:
                    outcome = "deadline" if budget.expired() else "cancelled"
                    raise
                except httpx.HTTPStatusError as exc:
                    if status is None:
                        status = exc.response.status_code
                    outcome = "http_status"
                    raise
                except httpx.HTTPError:
                    outcome = "transport_error"
                    raise
                finally:
                    LOG.log(
                        logging.INFO if outcome == "success" else logging.WARNING,
                        "load_guard_call outcome=%s status=%s duration_ms=%d",
                        outcome,
                        status if status is not None else "none",
                        int((loop.time() - started) * 1000),
                    )
            if loop.time() >= deadline:
                raise TimeoutError
    except Exception:
        raise HTTPException(503, "Inbound protection unavailable") from None
    return safe_ids


@app.post("/load")
async def load(request: Request):
    state = request.app.state
    authenticate_load(request, state.load_token_digest)
    if state.load_guard_timeout is None:
        raise HTTPException(503, "Load protection unavailable")
    # No await between checking and reserving a slot on the worker's event loop.
    if state.load_active_requests >= LOAD_MAX_ACTIVE_REQUESTS:
        raise HTTPException(503, "Load capacity unavailable")
    state.load_active_requests += 1
    try:
        urls = await read_load_urls(request)
        try:
            async with asyncio.TaskGroup() as group:
                tasks = [group.create_task(load_candidate(url, state.load_fetch_slots))
                         for url in urls]
            candidates = [(url, text) for url, task in zip(urls, tasks)
                          if (text := task.result()) is not None]
        except Exception:
            LOG.warning("load_dependency_failure stage=fetch_extract reason=unexpected")
            raise HTTPException(503, "Load dependency unavailable") from None
        if not candidates:
            return []

        safe_ids = await scan_load_candidates(
            state.load_guard_client, candidates, state.load_guard_timeout
        )
        return [{"page_content": text, "metadata": {"source": url}}
                for i, (url, text) in enumerate(candidates) if str(i) in safe_ids]
    finally:
        state.load_active_requests -= 1
