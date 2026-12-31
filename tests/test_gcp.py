"""本機改接真實 GCP 的工具：設定、權杖端點、診斷與完整流程（以假 Google 服務代替）。"""

import subprocess
from urllib.parse import urlsplit

import httpx
import psycopg
import pytest
from e2e import Admin, paid

from llm_gateway.console.labels import source_error
from llm_gateway.devtools import gcp
from llm_gateway.devtools.stack import DevStack

BASE = {
    "project": "demo-project",
    "model": "synthetic-gemini-standard",
    "input_price": "0.3",
    "output_price": "2.5",
}


def test_settings_accumulate_and_validate(tmp_path):
    f = tmp_path / "gcp.yaml"
    with pytest.raises(ValueError, match="--project"):
        gcp.Settings.update(f, {"model": "x"})
    gcp.Settings.update(f, {"project": "demo-project"})
    s = gcp.Settings.update(f, {"billing_view": "demo-project.billing.v", "project": None})
    assert (s.project, s.billing_view) == ("demo-project", "demo-project.billing.v")
    for bad in (
        {"billing_view": "a.b.c` WHERE 1=1 --"},
        {"project": "x&calc.exe"},
        {"account": "a@b.c&dir"},
        {"impersonate": "x"},
        {"input_price": "0"},
        {"output_price": "NaN"},
        {"fx": {"TWD": "abc"}},
    ):
        with pytest.raises(ValueError):
            gcp.Settings.update(f, bad)
    assert gcp.Settings.load(f) == s


def test_token_broker_rejects_unexpected_callers():
    calls = []
    b = gcp.TokenBroker(lambda: calls.append(1) or "tok")
    try:
        ok = {"Metadata-Flavor": "Google"}
        get = lambda url, h: httpx.get(url, headers=h, trust_env=False)  # noqa: E731
        assert get(b.url, ok).json()["access_token"] == "tok"
        assert get(b.url, ok).status_code == 200 and len(calls) == 1
        root = f"http://127.0.0.1:{urlsplit(b.url).port}"
        assert get(b.url, {}).status_code == 403
        assert get(f"{root}/token", ok).status_code == 403
        assert get(b.url, ok | {"Host": "evil.example"}).status_code == 403
    finally:
        b.close()


def test_gcloud_failure_is_explained(monkeypatch):
    monkeypatch.setattr(gcp.shutil, "which", lambda _: "gcloud")
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "ERROR: no account")

    monkeypatch.setattr(gcp.subprocess, "run", run)
    s = gcp.Settings(project="demo-project", impersonate="ro@demo-project.iam.gserviceaccount.com")
    with pytest.raises(RuntimeError, match="gcloud auth login"):
        gcp.gcloud_token(s)
    assert any("--impersonate-service-account=ro@" in x for x in seen[0])


@pytest.fixture
def pilot(tmp_path, new_db, monkeypatch):
    """以假服務代替 Google 的網址；其餘流程與 up --gcp 相同。"""
    s = gcp.Settings(**BASE, inference_methods=["fake.ChatCompletions"])
    st = DevStack(tmp_path / "gcp", owner_dsn=new_db(), gcp=s)
    asked = []

    def ask():
        asked.append(1)
        return next(iter(st.creds["upstream"]["gemini"]))

    st.ask_key, st.asked = ask, asked
    monkeypatch.setattr(gcp, "GEMINI_URL", f"{st.fakes_url}/gemini/v1beta/openai/chat/completions")
    monkeypatch.setattr(gcp, "MONITORING_URL", f"{st.fakes_url}/monitoring")
    monkeypatch.setattr(gcp, "BIGQUERY_URL", st.fakes_url)
    monkeypatch.setattr(gcp, "CA_FILE", str(st.root / "pki" / "fakes-ca.crt"))
    monkeypatch.setattr(gcp, "gcloud_token", lambda _: "fake-short-lived-token")
    yield st
    st.down()


def test_pilot_runs_restarts_and_changes_model(pilot):
    pilot.up()
    key = Admin(pilot, "admin").key()
    assert paid(pilot, key) == (200, None)
    secret = next(iter(pilot.creds["upstream"]["gemini"]))
    config = (pilot.root / "monitor.yaml").read_text(encoding="utf-8")
    assert "fake-short-lived-token" not in config and secret not in config
    assert pilot.policy["global_limits"]["daily_microusd"] == 1_000_000
    assert pilot.policy["anomaly"]["auto_revoke_on_external_use"] is False
    v = pilot.policy["version"]
    pilot.down()
    # 換模型與費率後重啟：不再詢問金鑰，政策與映射自動升版
    pilot.gcp.model, pilot.gcp.input_price = "synthetic-gemini-large", "1.25"
    pilot.gcp.sku_ids = ["SKU-IN"]
    pilot.up()
    assert pilot.asked == [1] and pilot.policy["version"] == v + 1
    assert paid(pilot, key) == (200, None)
    with psycopg.connect(pilot.owner_dsn) as c:
        used = c.execute("SELECT model_id FROM requests ORDER BY created_at").fetchall()
        skus = c.execute("SELECT DISTINCT sku_ids FROM prices").fetchall()
    assert [m for (m,) in used] == ["synthetic-gemini-standard", "synthetic-gemini-large"]
    assert skus == [(["SKU-IN"],)]


def test_report_guides_until_ready(pilot):
    pilot.prepare()
    broker = pilot.broker
    lines: list[str] = []

    def run(**changes):
        lines.clear()
        for k, v in changes.items():
            setattr(pilot.gcp, k, v)
        return gcp.report(pilot.gcp, broker.url, source_error, lines.append), "\n".join(lines)

    ready, text = run(inference_methods=[])
    assert not ready and "--billing-view" in text and "--inference-method" in text
    ready, text = run(billing_view="demo-project.billing.v")
    assert not ready and "尚無資料" in text
    row = {"window_start": 0, "project_id": "demo-project", "service_id": "SVC-1", "sku_id": "SKU-IN"}
    row |= {"currency": "TWD", "cost": "1.5", "credits": "0", "export_time": 0}
    with pilot.fakes() as c:
        c.post("/_test/set", json={"billing": [row]}).raise_for_status()
    ready, text = run()
    assert not ready and "SVC-1" in text and "--fx TWD=" in text
    ready, text = run(
        fx={"TWD": "0.03"}, sku_ids=["SKU-IN"], billing_service_id="SVC-1", inference_methods=["m"]
    )
    assert ready and "已可完整對帳" in text
