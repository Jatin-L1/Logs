"""Optional provider reasoning over bounded, source-free evidence."""

import json
import logging
import os
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

ADVICE = {
    "boundary": "Record the failed operation at the handler that decides whether to recover or propagate.",
    "fallback": "Include a fixed description of the fallback so operators can recognize degraded behavior.",
    "privacy": "Use an allowlisted event description and omit request, credential and exception payloads.",
    "noise": "Emit the terminal outcome once. Track intermediate retry attempts with a metric if available.",
    "correlation": "Reuse the logger's existing correlation context when it is already bound.",
    "review": "Confirm which application boundary owns this failure before adding a persistent event.",
}
SYSTEM = (
    "You are reviewing observability findings. Each item contains only measured static evidence. "
    "Choose exactly one advice code per item: boundary, fallback, privacy, noise, correlation, review. "
    "Use privacy for sensitive logs, noise for duplicates, fallback for swallowed failures. "
    "For remaining items use your judgment about path stability and confidence. "
    'Return JSON only as {"items":[{"index":0,"advice":"boundary"}]}. '
    "Do not include code, free text or any extra keys."
)
MAX_RESPONSE = 128 * 1024


@dataclass
class Provider:
    kind: str
    base_url: str
    model: str
    api_key: str

    @classmethod
    def configured(cls):
        kind = os.getenv("LOGGUARD_AI_PROVIDER", "off").lower()
        if kind == "off":
            return None
        presets = {
            "openai": "https://api.openai.com/v1",
            "anthropic": "https://api.anthropic.com/v1",
            "ollama": "http://127.0.0.1:11434/v1",
        }
        if kind not in presets:
            raise ValueError("Use off, openai, anthropic or ollama for LOGGUARD_AI_PROVIDER.")
        base = os.getenv("LOGGUARD_AI_BASE_URL", presets[kind]).rstrip("/")
        target = urlsplit(base)
        if (
            not target.hostname
            or target.username
            or target.password
            or target.query
            or target.fragment
            or (
                target.scheme != "https"
                and not (target.scheme == "http" and target.hostname in {"127.0.0.1", "localhost", "::1"})
            )
        ):
            raise ValueError("Provider URL must use HTTPS or local loopback HTTP.")
        model = os.getenv("LOGGUARD_AI_MODEL", "")
        key = os.getenv("LOGGUARD_AI_API_KEY", "")
        if not model or (kind != "ollama" and not key):
            raise ValueError("Set the provider model and API key before enabling AI.")
        return cls(kind, base, model, key)

    def analyze(self, client, evidence, metrics):
        instructions = json.dumps(evidence, separators=(",", ":"))
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": instructions}],
            "max_tokens": 500,
            "temperature": 0,
        }
        headers = {}
        if self.kind == "anthropic":
            url = self.base_url + "/messages"
            headers = {"x-api-key": self.api_key, "anthropic-version": "2023-06-01"}
            body["system"] = SYSTEM
        else:
            url = self.base_url + "/chat/completions"
            if self.api_key:
                headers = {"Authorization": "Bearer " + self.api_key}
            body["messages"].insert(0, {"role": "system", "content": SYSTEM})
            body["response_format"] = {"type": "json_object"}
        for attempt in range(2):
            metrics["requests"] += 1
            try:
                with client.stream("POST", url, headers=headers, json=body) as response:
                    response.raise_for_status()
                    content = bytearray()
                    started = time.monotonic()
                    for chunk in response.iter_bytes():
                        content.extend(chunk)
                        if len(content) > MAX_RESPONSE or time.monotonic() - started > 12:
                            raise ValueError("Provider reply exceeded its budget.")
                payload = json.loads(content)
                usage = payload.get("usage", {})
                metrics["input_tokens"] += int(usage.get("input_tokens", usage.get("prompt_tokens", 0)))
                metrics["output_tokens"] += int(
                    usage.get("output_tokens", usage.get("completion_tokens", 0))
                )
                metrics["usage_reported"] |= bool(usage)
                if self.kind == "anthropic":
                    answer = "".join(
                        block["text"] for block in payload["content"] if block["type"] == "text"
                    )
                else:
                    answer = payload["choices"][0]["message"]["content"]
                items = json.loads(answer)["items"]
                if not isinstance(items, list) or len(items) > len(evidence):
                    raise ValueError("Unexpected provider response.")
                recommendations = {}
                for item in items:
                    if set(item) != {"index", "advice"}:
                        continue
                    index, code = item["index"], item["advice"]
                    if type(index) is int and 0 <= index < len(evidence) and code in ADVICE:
                        recommendations[index] = ADVICE[code]
                return recommendations
            except httpx.HTTPStatusError as exc:
                retryable = exc.response.status_code in {429, 500, 502, 503, 504}
                if not retryable or attempt:
                    break
            except httpx.TransportError:
                if attempt:
                    break
            except (ValueError, TypeError, KeyError, IndexError, AttributeError, RecursionError):
                break
            time.sleep(0.3 * (attempt + 1))
        metrics["failed_batches"] += 1
        return {}


def enrich(issues, *, enabled, provider=None, transport=None):
    metrics = {
        "provider": "off",
        "requests": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "failed_batches": 0,
        "enriched": 0,
        "usage_reported": False,
    }
    if not enabled:
        return metrics
    try:
        provider = provider or Provider.configured()
    except ValueError:
        logging.getLogger("logguard").warning(
            '{"event":"ai_enrichment_unavailable","reason":"configuration_error"}'
        )
        metrics.update(provider="configuration error", failed_batches=1)
        return metrics
    if not provider:
        return metrics
    metrics["provider"] = provider.kind
    started = time.monotonic()
    with httpx.Client(
        timeout=httpx.Timeout(10, connect=4), follow_redirects=False, transport=transport
    ) as client:
        for start in range(0, min(len(issues), 48), 8):
            if time.monotonic() - started > 25:
                break
            batch = issues[start : start + 8]
            evidence = []
            for index, issue in enumerate(batch):
                flows = issue["execution_flows"]
                evidence.append(
                    {
                        "index": index,
                        "rule": issue["rule"],
                        "category": issue["category"],
                        "severity": issue["severity"],
                        "confidence": issue["confidence"],
                        "observed_paths": len(flows),
                        "longest_path": max(map(len, flows), default=0),
                        "has_validated_insertion": bool(issue["patch"]),
                    }
                )
            for index, advice in provider.analyze(client, evidence, metrics).items():
                batch[index]["ai_advice"] = advice
                metrics["enriched"] += 1
    return metrics
