#!/usr/bin/env python3
"""Airlock acceptance suite. Run on the Docker Compose host.

Usage: python3 airlock_v034_tests.py
Read-only: no containers are stopped, no application files are modified,
and SearXNG is mocked to inspect the exact outbound query.
"""
import subprocess
import sys
import time
from pathlib import Path

INNER = r'''
import asyncio
import json
import os
import urllib.request
from types import SimpleNamespace
import httpx
from fastapi import HTTPException
import main as m

results = []

def report(name, ok, detail):
    results.append((name, "PASS" if ok else "FAIL", detail))

def skip(name, detail):
    results.append((name, "SKIP", detail))

policy = m.load_policy()

async def invoke(query, *, analyzer=None, anonymizer=None, fail_stage=None):
    """Live Presidio by default; fake SearXNG records q and never goes online."""
    seen = []
    def fake_search(request):
        seen.append(str(request.url.params.get("q", "")))
        return httpx.Response(200, json={"results": [
            {"url": "https://example.org/test", "title": "Fixture", "content": "Fixture"}
        ]})
    async def fake_privacy(request):
        if fail_stage == "analyzer" and request.url.path == "/analyze":
            raise httpx.ConnectError("simulated outage")
        if fail_stage == "anonymizer" and request.url.path == "/anonymize":
            raise httpx.ConnectError("simulated outage")
        if request.url.path == "/analyze" and analyzer is not None:
            return httpx.Response(200, json=analyzer)
        if request.url.path == "/anonymize" and anonymizer is not None:
            return httpx.Response(200, json=anonymizer)
        # Use the real internal Presidio services, not external web search.
        async with httpx.AsyncClient(timeout=httpx.Timeout(5.0, connect=2.0), trust_env=False) as real:
            return await real.request(request.method, str(request.url), content=request.content,
                                      headers={"content-type": "application/json"})
    async with httpx.AsyncClient(transport=httpx.MockTransport(fake_privacy)) as pc, \
               httpx.AsyncClient(transport=httpx.MockTransport(fake_search)) as sc:
        m.app.state.policy = policy
        m.app.state.presidio_client = pc
        m.app.state.searxng_client = sc
        try:
            response = await m.search(m.SearchRequest(query=query, count=5), SimpleNamespace(app=m.app))
            status = 200
        except HTTPException as exc:
            status, response = exc.status_code, None
    return status, response, seen

async def main():
    try:
        with urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=5) as r:
            data = json.load(r)
            report("HTTP health", r.status == 200 and data.get("status") == "ok", "HTTP " + str(r.status))
    except Exception as e:
        report("HTTP health", False, type(e).__name__)

    report("Application version", m.app.version == "0.3.4", "version=" + m.app.version)
    names = list(policy["entities"])
    mapped = all(policy["anonymizers"].get(n) == {"type": "redact"} for n in names)
    report("Redact mapping", bool(names) and mapped, "active=" + str(len(names)) + "; all mapped=" + str(mapped))
    report("Uvicorn launcher", os.path.getsize("/usr/local/bin/uvicorn") > 0,
           "nonempty=" + str(os.path.getsize("/usr/local/bin/uvicorn") > 0))

    status, _, q = await invoke("nginx [ERROR] 502")
    report("Bracketed-term preservation", status == 200 and q == ["nginx [ERROR] 502"],
           "q matches expected=" + str(q == ["nginx [ERROR] 502"]))

    pii = [
        ("Email", "test.user@example.com", "EMAIL_ADDRESS"),
        ("Ukrainian phone", "+380671234567", "PHONE_NUMBER"),
        ("IPv4", "192.0.2.17", "IP_ADDRESS"),
        ("IPv6", "2001:db8::1", "IP_ADDRESS"),
    ]
    for label, value, entity in pii:
        if entity not in policy["entities"]:
            skip(label + " PII-only", "entity disabled in policy")
            continue
        try:
            status, body, q = await invoke(value)
            report(label + " PII-only", status == 200 and body == [] and not q,
                   "HTTP " + str(status) + "; empty=" + str(body == []) + "; searx_calls=" + str(len(q)))
        except Exception as e:
            report(label + " PII-only", False, type(e).__name__)

    # Mixed case must contain the technical terms, with all synthetic PII absent.
    mixed = "nginx TLS test.user@example.com +380671234567 192.0.2.17"
    try:
        status, body, q = await invoke(mixed)
        cleaned = q[0] if q else ""
        good = (status == 200 and len(q) == 1 and "nginx" in cleaned and "TLS" in cleaned
                and all(v not in cleaned for v in ("test.user@example.com", "+380671234567", "192.0.2.17"))
                and "[" not in cleaned and "nginxTLS" not in cleaned)
        report("Mixed PII exact outbound q", good,
               "HTTP " + str(status) + "; clean=" + str(good) + "; searx_calls=" + str(len(q)))
    except Exception as e:
        report("Mixed PII exact outbound q", False, type(e).__name__)

    try:
        status, body, q = await invoke("nginx(test.user@example.com)error")
        report("Adjacent-text observation", status == 200 and len(q) == 1 and "test.user@example.com" not in q[0],
               "PII absent=" + str(bool(q) and "test.user@example.com" not in q[0]) + "; q=" + repr(q[0] if q else ""))
    except Exception as e:
        report("Adjacent-text observation", False, type(e).__name__)

    for stage in ("analyzer", "anonymizer"):
        try:
            status, body, q = await invoke("test.user@example.com", fail_stage=stage)
            report(stage.title() + " fail-closed", status == 503 and not q,
                   "HTTP " + str(status) + "; searx_calls=" + str(len(q)))
        except Exception as e:
            report(stage.title() + " fail-closed", False, type(e).__name__)

    for label, malformed in (("Missing text", {}), ("Non-string text", {"text": 12})):
        try:
            email = "test.user@example.com"
            detection = [{"entity_type": "EMAIL_ADDRESS", "start": 0, "end": len(email), "score": 0.99}]
            status, body, q = await invoke(email, analyzer=detection, anonymizer=malformed)
            report(label + " fail-closed", status == 503 and not q,
                   "HTTP " + str(status) + "; searx_calls=" + str(len(q)))
        except Exception as e:
            report(label + " fail-closed", False, type(e).__name__)

    try:
        email = "test.user@example.com"
        detection = [{"entity_type": "EMAIL_ADDRESS", "start": 0, "end": len(email), "score": 0.99}]
        status, body, q = await invoke(email, analyzer=detection, anonymizer={"text": ""})
        report("Valid empty redact response", status == 200 and body == [] and not q,
               "HTTP " + str(status) + "; empty=" + str(body == []) + "; searx_calls=" + str(len(q)))
    except Exception as e:
        report("Valid empty redact response", False, type(e).__name__)

    # Policy score filtering remains unchanged; no external dependency needed.
    try:
        example = "1234567890"
        phone = {"entity_type": "PHONE_NUMBER", "start": 0, "end": 10, "score": 0.29}
        below = m.validate_detections([phone], example, policy) == []
        report("Per-entity threshold", below, "below-threshold excluded=" + str(below))
    except Exception as e:
        report("Per-entity threshold", False, type(e).__name__)

    for label, text in (("Technical numerics", "nginx port 8080 HTTP 502 version 1.2.3"),
                        ("Mixed EN/UK/RU", "nginx помилка ошибка HTTP 502 порт 8080")):
        try:
            status, body, q = await invoke(text)
            good = status == 200 and q == [text]
            report(label + " false-positive", good, "preserved=" + str(good))
        except Exception as e:
            report(label + " false-positive", False, type(e).__name__)

    try:
        m.SearchRequest(query="", count=5)
        valid = False
    except Exception:
        valid = True
    report("Empty input validation", valid, "rejected=" + str(valid))
    try:
        m.SearchRequest(query="valid", count=100)
        valid = False
    except Exception:
        valid = True
    report("Count upper bound", valid, "rejected=" + str(valid))

    # Explicitly distinguish mocked behavior from deployed GitHub build verification.
    for name, verdict, detail in results:
        print("TEST: " + name)
        print("OUTPUT: " + detail)
        print("VERDICT: " + verdict)
        print()
'''


def main():
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    cmd = ["docker", "compose", "exec", "-T", "airlock", "python", "-"]
    try:
        run = subprocess.run(cmd, input=INNER + "\nasyncio.run(main())\n", text=True,
                             capture_output=True, timeout=180)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        print("TEST: Container suite\nOUTPUT: " + type(exc).__name__ + "\nVERDICT: FAIL")
        return 1
    if run.returncode:
        print("TEST: Container suite\nOUTPUT: docker exec failed (exit " + str(run.returncode) + ")\nVERDICT: FAIL")
        print("Diagnostic: " + run.stderr.strip()[-400:])
        return 1
    print("AIRLOCK v0.3.4 ACCEPTANCE RESULTS\n")
    print(run.stdout, end="")

    extra_failed = False
    # Log hygiene: inspect only logs produced since test start; do not print contents.
    try:
        logs = subprocess.run(["docker", "compose", "logs", "--no-color", "--since", started, "airlock"],
                              capture_output=True, text=True, timeout=15, check=True).stdout
        markers = ("test.user@example.com", "+380671234567", "192.0.2.17",
                   "authorization:", "nginx [ERROR] 502")
        bad = any(x.lower() in logs.lower() for x in markers)
        extra_failed = extra_failed or bad
        print("TEST: Log hygiene")
        print("OUTPUT: sensitive markers present=" + str(bad))
        print("VERDICT: " + ("FAIL" if bad else "PASS") + "\n")
    except Exception as exc:
        print("TEST: Log hygiene\nOUTPUT: " + type(exc).__name__ + "\nVERDICT: SKIP\n")

    dockerfile = Path("search-airlock/Dockerfile")
    if not dockerfile.exists():
        dockerfile = Path("Dockerfile")
    print("TEST: Dockerfile build guard")
    if dockerfile.exists():
        text = dockerfile.read_text()
        ok = "test -s /usr/local/bin/uvicorn" in text and "python -m uvicorn --version" in text
        extra_failed = extra_failed or not ok
        print("OUTPUT: expected guard present=" + str(ok))
        print("VERDICT: " + ("PASS" if ok else "FAIL"))
    else:
        print("OUTPUT: Dockerfile not found at expected local paths")
        print("VERDICT: SKIP")
    print("\nTEST: GitHub Actions build execution")
    print("OUTPUT: CI build logs not available to local test script")
    print("VERDICT: SKIP")

    lines = [line.removeprefix("VERDICT: ") for line in run.stdout.splitlines()
             if line.startswith("VERDICT: ")]
    return 1 if "FAIL" in lines or extra_failed else 0


if __name__ == "__main__":
    sys.exit(main())