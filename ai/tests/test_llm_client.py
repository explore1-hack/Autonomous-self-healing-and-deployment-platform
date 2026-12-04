"""Unit tests for ai_triage.llm_client using httpx.MockTransport (Req 4, 12.4)."""

import json

import httpx
import pytest

from ai_triage import config
from ai_triage.config import Settings
from ai_triage.errors import ClassifiedAiError
from ai_triage.llm_client import call_llm
from ai_triage.prompt import build_prompt

KEY = "sk-test-SUPERSECRETKEY123456"
BASE = "https://llm.example.invalid/v1"
PROMPT_TEXT = "UNIQUE-PROMPT-CONTENT-XYZ"
PROMPT = {
    "messages": [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": PROMPT_TEXT},
    ],
    "data_section": "{}",
    "dropped": 0,
}


def settings(**kw):
    base = dict(
        redis_url="redis://x",
        llm_api_key=KEY,
        llm_base_url=BASE,
        llm_model="test-model",
    )
    base.update(kw)
    return Settings(**base)


def ok_response(content='{"items":[]}', usage=None):
    body = {"choices": [{"message": {"content": content}}]}
    if usage is not None:
        body["usage"] = usage
    return httpx.Response(200, json=body)


class Recorder:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, request):
        self.requests.append(request)
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def run(responses, st=None, prompt=PROMPT):
    rec = Recorder(responses)
    sleeps = []
    client = httpx.Client(transport=httpx.MockTransport(rec))
    try:
        out = call_llm(prompt, st or settings(), client=client, sleep=sleeps.append)
    finally:
        client.close()
    return out, rec, sleeps


def run_err(responses, st=None):
    rec = Recorder(responses)
    sleeps = []
    client = httpx.Client(transport=httpx.MockTransport(rec))
    with pytest.raises(ClassifiedAiError) as ei:
        call_llm(PROMPT, st or settings(), client=client, sleep=sleeps.append)
    client.close()
    return ei.value, rec, sleeps


def assert_clean(err):
    s = str(err) + err.message
    assert KEY not in s
    assert "llm.example" not in s and BASE not in s
    assert PROMPT_TEXT not in s


def test_success_returns_content_and_usage():
    usage = {"prompt_tokens": 3, "completion_tokens": 4}
    (content, got_usage), rec, sleeps = run([ok_response('{"items":[1]}', usage)])
    assert content == '{"items":[1]}'
    assert got_usage == usage
    assert len(rec.requests) == 1 and sleeps == []


def test_exact_request():
    _, rec, _ = run([ok_response()])
    req = rec.requests[0]
    assert req.method == "POST"
    assert str(req.url) == BASE + "/chat/completions"
    assert req.headers["authorization"] == f"Bearer {KEY}"
    body = json.loads(req.content)
    assert body["model"] == "test-model"
    assert body["temperature"] == 0
    assert body["response_format"] == {"type": "json_object"}
    assert body["messages"] == PROMPT["messages"]
    assert body["max_tokens"] == config.LLM_MAX_OUTPUT_TOKENS


def test_accepts_real_build_prompt_dict_and_messages_list():
    p = build_prompt([])
    _, rec, _ = run([ok_response()], prompt=p)
    assert json.loads(rec.requests[0].content)["messages"] == p["messages"]
    _, rec, _ = run([ok_response()], prompt=PROMPT["messages"])
    assert json.loads(rec.requests[0].content)["messages"] == PROMPT["messages"]


def test_trailing_slash_base_url():
    _, rec, _ = run([ok_response()], st=settings(llm_base_url=BASE + "/"))
    assert str(rec.requests[0].url) == BASE + "/chat/completions"


def test_400_response_format_retries_once_without_it():
    resp400 = httpx.Response(400, text="Unsupported parameter: response_format")
    (content, _), rec, sleeps = run([resp400, ok_response()])
    assert content == '{"items":[]}'
    assert len(rec.requests) == 2
    assert "response_format" in json.loads(rec.requests[0].content)
    assert "response_format" not in json.loads(rec.requests[1].content)
    assert sleeps == []


def test_400_unrelated_is_not_retried():
    err, rec, _ = run_err([httpx.Response(400, text="bad model")])
    assert err.code == "llm_error"
    assert len(rec.requests) == 1
    assert "400" in str(err)
    assert_clean(err)


def test_retry_after_value_is_capped_and_retried_once():
    r429 = httpx.Response(429, headers={"Retry-After": "999"}, text="slow down")
    (content, _), rec, sleeps = run([r429, ok_response()])
    assert len(rec.requests) == 2
    assert sleeps == [config.RETRY_AFTER_MAX_SECONDS]
    assert config.RETRY_AFTER_MAX_SECONDS == 10


def test_retry_after_small_value_honored_and_default_delay():
    r429 = httpx.Response(429, headers={"Retry-After": "3"})
    _, _, sleeps = run([r429, ok_response()])
    assert sleeps == [3]
    _, _, sleeps = run([httpx.Response(429), ok_response()])
    assert sleeps == [config.RETRY_DELAY_SECONDS]


def test_429_twice_is_rate_limited():
    err, rec, sleeps = run_err([httpx.Response(429), httpx.Response(429)])
    assert err.code == "llm_rate_limited"
    assert len(rec.requests) == 2 and len(sleeps) == 1
    assert_clean(err)


def test_timeout_retried_once_then_llm_timeout():
    err, rec, sleeps = run_err(
        [httpx.ReadTimeout("t", request=None), httpx.ConnectTimeout("t", request=None)]
    )
    assert err.code == "llm_timeout"
    assert len(rec.requests) == 2
    assert sleeps == [config.RETRY_DELAY_SECONDS]
    assert_clean(err)


def test_timeout_then_success():
    (content, _), rec, sleeps = run(
        [httpx.ReadTimeout("t", request=None), ok_response()]
    )
    assert content == '{"items":[]}'
    assert len(rec.requests) == 2


def test_5xx_retried_once_then_llm_error():
    err, rec, sleeps = run_err(
        [httpx.Response(503, text=f"{KEY} body"), httpx.Response(500, text="oops")]
    )
    assert err.code == "llm_error"
    assert len(rec.requests) == 2 and len(sleeps) == 1
    assert_clean(err)


def test_5xx_then_success():
    (content, _), _, _ = run([httpx.Response(502), ok_response()])
    assert content == '{"items":[]}'


def test_connection_error_classified_and_clean():
    err, rec, _ = run_err(
        [httpx.ConnectError(f"fail {KEY} {BASE}"), httpx.ConnectError("again")]
    )
    assert err.code == "llm_error"
    assert len(rec.requests) == 2
    assert_clean(err)


def test_oversize_body_is_classified_error():
    big = httpx.Response(200, content=b"x" * (config.MAX_RESPONSE_BODY_BYTES + 1))
    err, rec, _ = run_err([big])
    assert err.code == "llm_error"
    assert len(rec.requests) == 1
    assert_clean(err)


@pytest.mark.parametrize(
    "resp",
    [
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"choices": []}),
        httpx.Response(200, json={"choices": [{"message": {"content": 5}}]}),
    ],
)
def test_malformed_success_body_is_llm_error(resp):
    err, _, _ = run_err([resp])
    assert err.code == "llm_error"
    assert_clean(err)


def test_non_https_base_url_rejected():
    for base in ("http://llm.example.invalid/v1", "ftp://x/v1", "llm.example.invalid"):
        err, rec, _ = run_err([ok_response()], st=settings(llm_base_url=base))
        assert err.code == "ai_unavailable"
        assert rec.requests == []
        assert KEY not in str(err)


@pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
def test_localhost_http_allowed(host):
    _, rec, _ = run([ok_response()], st=settings(llm_base_url=f"http://{host}:8080/v1"))
    assert str(rec.requests[0].url) == f"http://{host}:8080/v1/chat/completions"


@pytest.mark.parametrize(
    "field", ["llm_api_key", "llm_base_url", "llm_model"]
)
def test_missing_config_is_ai_unavailable(field):
    value = ""
    err, rec, _ = run_err([ok_response()], st=settings(**{field: value}))
    assert err.code == "ai_unavailable"
    assert str(err) == "ai_unavailable: LLM not configured" or "https" in str(err)
    assert rec.requests == []
    assert_clean(err)
