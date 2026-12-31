"""管理介面：以真實 Chrome 操作（T19–T24、T29–T31 的介面部分）。"""

import os
import re
from decimal import Decimal
from pathlib import Path

import httpx
import pytest
from e2e import Admin, body, client, external_ready, fresh_totp, paid, sql

sync_api = pytest.importorskip("playwright.sync_api")
expect = sync_api.expect
SHOTS = os.environ.get("CONSOLE_SHOTS")
PAGES = ["/", "/projects", "/keys", "/costs", "/incidents", "/system", "/reviews"]


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        try:
            b = p.chromium.launch(channel="chrome")
        except sync_api.Error:
            try:
                b = p.chromium.launch()
            except sync_api.Error:
                pytest.skip("沒有可用的 Chrome／Chromium")
        yield b
        b.close()


@pytest.fixture(scope="module")
def login(stack, browser):
    opened = {}

    def go(user, **kw):
        if user in opened and not kw:
            return opened[user]
        ctx = browser.new_context(base_url=stack.console_url, locale="zh-TW", **kw)
        page = ctx.new_page()
        page.problems = []
        page.on("console", lambda m: m.type == "error" and page.problems.append(m.text))
        page.on("pageerror", lambda e: page.problems.append(str(e)))
        page.goto("/")
        expect(page).to_have_url(re.compile("/login$"))
        page.get_by_label("帳號").fill(user)
        page.get_by_label("密碼").fill(stack.creds["users"][user]["password"])
        page.get_by_label("驗證碼").fill(fresh_totp(stack, user))
        page.get_by_role("button", name="登入").click()
        expect(page.get_by_role("heading", level=1)).not_to_have_text("登入管理介面")
        opened.setdefault(user, page)
        return page

    yield go


def shot(page, name):
    if SHOTS:
        Path(SHOTS).mkdir(parents=True, exist_ok=True)
        page.screenshot(path=f"{SHOTS}/{name}.png", full_page=True)


def test_login_cookie_headers_and_logout(stack, browser):
    user = "observer"
    ctx = browser.new_context(base_url=stack.console_url)
    page = ctx.new_page()
    page.goto("/login")
    page.get_by_label("帳號").fill(user)
    page.get_by_label("密碼").fill("wrong-password")
    page.get_by_label("驗證碼").fill("000000")
    page.get_by_role("button", name="登入").click()
    expect(page.get_by_role("alert")).to_be_visible()
    page.get_by_label("帳號").fill(user)
    page.get_by_label("密碼").fill(stack.creds["users"][user]["password"])
    page.get_by_label("驗證碼").fill(fresh_totp(stack, user))
    page.get_by_role("button", name="登入").click()
    expect(page.get_by_role("navigation")).to_be_visible()
    cookies = ctx.cookies()
    assert cookies and all(c["httpOnly"] and c["secure"] and c["sameSite"] == "Strict" for c in cookies)
    assert page.evaluate("[localStorage.length, sessionStorage.length]") == [0, 0]
    r = page.goto("/keys")
    h = r.headers
    assert h["cache-control"] == "no-store" and "frame-ancestors 'none'" in h["content-security-policy"]
    # 觀察者看不到任何寫入操作，也看不到其他專案
    assert page.get_by_text("核發虛擬金鑰").count() == 0
    page.goto("/projects")
    assert page.get_by_text("客服專案").count() == 0 and page.get_by_text("調整額度與模型").count() == 0
    token = {c["name"]: c["value"] for c in cookies}
    page.get_by_role("button", name="登出").click()
    expect(page).to_have_url(re.compile("/login$"))
    page.go_back()
    assert page.get_by_role("navigation").count() == 0
    r = httpx.get(f"{stack.console_url}/keys", cookies=token)
    assert r.status_code == 303


def test_all_pages_render(stack, login):
    key = Admin(stack, "admin").key()
    for text in ("你好", "[[500]]", "[[slow]]"):
        with client(stack, key) as c:
            c.post("chat/completions", json=body(text))
    page = login("operator")
    for path in PAGES:
        r = page.goto(path)
        assert r.status == 200
        expect(page.get_by_role("heading", level=1)).to_be_visible()
        text = page.inner_text("body")
        assert not re.search(r"\b(None|undefined|NaN|Undefined)\b", text), path
        shot(page, "wide-" + (path.strip("/") or "overview"))
    assert page.problems == []


@pytest.mark.parametrize("scheme", ["light", "dark"])
def test_narrow_and_dark_have_no_page_overflow(stack, login, scheme):
    page = login("reviewer", viewport={"width": 390, "height": 844}, color_scheme=scheme)
    for path in PAGES:
        page.goto(path)
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), path
        shot(page, f"{scheme}-narrow-" + (path.strip("/") or "overview"))
    assert page.problems == []


def test_issue_rotate_revoke_key(stack, login):
    page = login("manager")
    page.goto("/keys")
    form = page.locator("form[action='/keys']")
    if not form.is_visible():
        page.get_by_text("核發虛擬金鑰").click()
    form.get_by_label("擁有者").fill("介面測試<script>alert(1)</script>")
    form.get_by_role("button", name="核發").click()
    key = page.locator("#secret").inner_text()
    shot(page, "key-created")
    assert paid(stack, key)[0] == 200
    pid = "_".join(key.split("_")[:2])
    page.reload()
    assert key not in page.content()
    page.goto("/keys")
    assert key not in page.content() and "<script>alert" not in page.content()
    row = page.locator("tr", has_text=pid)
    row.get_by_text("輪替").click()
    row.get_by_label("舊金鑰保留時數").fill("0")
    row.get_by_role("button", name="產生新金鑰").click()
    new = page.locator("#secret").inner_text()
    assert paid(stack, key)[0] == 401 and paid(stack, new)[0] == 200
    page.goto("/keys")
    row = page.locator("tr", has_text="_".join(new.split("_")[:2]))
    row.get_by_text("調整額度").click()
    limits = row.locator("form[action$='/limits']")
    limits.get_by_label("每小時金額").fill("0")
    limits.get_by_label("理由").fill("測試調降")
    shot(page, "key-limits")
    limits.get_by_role("button", name="更新額度").click()
    expect(page.get_by_role("status")).to_contain_text("額度已更新")
    assert paid(stack, new) == (429, "credential_hourly_budget_exceeded")
    row.get_by_text("撤銷", exact=True).click()
    row.locator("form[action$='/revoke']").get_by_label("理由").fill("測試結束")
    row.get_by_role("button", name="永久撤銷").click()
    expect(page.get_by_role("status")).to_contain_text("已撤銷")
    assert paid(stack, new)[0] == 401


def test_quota_direct_and_model_review(stack, login):
    external_ready(stack)
    page = login("admin")  # 專案範圍為 * 才看得到尚未核准給專案的模型

    def submit(daily, model=None):
        page.goto("/projects")
        card = page.locator("#research")
        card.get_by_text("調整額度與模型").click()
        card.get_by_label("每日金額").fill(daily)
        card.get_by_label("每小時金額").fill("4")
        if model:
            card.get_by_label(model).check()
        card.get_by_label("理由").fill("調整測試額度")
        card.get_by_role("button", name="檢視變更").click()

    def current():
        return sql(
            stack,
            "SELECT daily_microusd AS d FROM project_settings WHERE project_id='research' ORDER BY version DESC",
        )[0]["d"]

    submit("999")
    expect(page.get_by_text("超出硬上限")).to_be_visible()
    submit("8")
    shot(page, "quota-confirm")
    page.get_by_role("button", name="送出變更").click()
    expect(page.get_by_role("status")).to_contain_text("已生效")
    assert current() == 8_000_000
    submit("9")
    page.get_by_role("button", name="送出變更").click()
    expect(page.get_by_role("status")).to_contain_text("已生效")
    assert current() == 9_000_000
    submit("9.5", "chat-large")
    expect(page.get_by_text("須由第二人核准")).to_be_visible()
    page.get_by_role("button", name="送出變更").click()
    expect(page.get_by_role("status")).to_contain_text("第二人核准前不會生效")
    assert current() == 9_000_000
    page.goto("/reviews")
    assert page.get_by_role("button", name="核准").count() == 0
    other = login("reviewer")
    other.goto("/reviews")
    shot(other, "review-pending")
    other.get_by_role("button", name="核准").first.click()
    expect(other.get_by_role("status")).to_contain_text("已核准")
    assert current() == int(Decimal("9.5") * 1_000_000)


def test_suspend_requires_confirm_and_lift(stack, login):
    key = Admin(stack, "admin").key()
    page = login("operator")
    page.goto("/incidents")
    form = page.locator("form[action='/incidents/suspend']")
    form.get_by_label("目標").select_option("project:research")
    form.get_by_label("理由").fill("介面停用測試")
    page.once("dialog", lambda d: d.dismiss())
    form.get_by_role("button").click()
    assert paid(stack, key)[0] == 200
    page.once("dialog", lambda d: d.accept())
    form.get_by_role("button").click()
    expect(page.get_by_role("status")).to_contain_text("不代表外部盜用已停止")
    assert paid(stack, key) == (403, "access_suspended")
    shot(page, "suspended")
    page.get_by_text("申請復原").first.click()
    lift = page.locator("form[action='/changes/lift_suspension']").first
    lift.get_by_label("理由").fill("測試完成")
    lift.get_by_role("button").click()
    assert paid(stack, key)[0] == 403
    other = login("reviewer")
    other.goto("/reviews")
    other.get_by_role("button", name="核准").first.click()
    expect(other.get_by_role("status")).to_contain_text("已核准")
    assert paid(stack, key)[0] == 200


def test_csrf_and_foreign_origin(stack, login):
    page = login("operator")
    page.goto("/incidents")
    data = {"target": "project:research", "reason": "偽造請求", "credential": ""}
    cookies = {c["name"]: c["value"] for c in page.context.cookies()}
    csrf = page.locator("input[name=csrf]").first.input_value()
    url = f"{stack.console_url}/incidents/suspend"
    assert httpx.post(url, data=data, cookies=cookies).status_code == 403
    evil = {"origin": "https://evil.example", "sec-fetch-site": "cross-site"}
    r = httpx.post(url, data=data | {"csrf": csrf}, cookies=cookies, headers=evil)
    assert r.status_code == 403
    assert not sql(stack, "SELECT 1 FROM suspensions WHERE reason='偽造請求'")


def test_control_down_shows_unknown_not_zero(stack, login):
    page = login("operator")
    page.goto("/")
    stack.stop("authorization", kill=True)
    try:
        r = page.goto("/incidents")
        assert r.status == 503
        expect(page.locator("body")).to_contain_text("狀態未知")
        shot(page, "control-down")
    finally:
        stack.start("authorization")
    assert page.goto("/").status == 200


def test_gcp_section_is_read_only_and_testable(stack, login):
    page = login("operator")
    page.goto("/system")
    card = page.locator("#google")
    expect(card).to_contain_text("本機模擬的 Google 服務")
    expect(card).to_contain_text("llm-gateway-dev.billing.gateway_view")
    assert card.locator("input:not([type=hidden])").count() == 0
    card.get_by_role("button", name="測試連線").click()
    expect(page.get_by_role("status")).to_contain_text("已送出連線測試")
    for _ in range(20):
        page.goto("/system")
        if page.locator("#google li").count() == 3:
            break
        page.wait_for_timeout(500)
    assert page.locator("#google li .badge", has_text="正常").count() == 3
    shot(page, "gcp-section")
    other = login("manager")
    other.goto("/system")
    assert other.locator("#google").count() == 0
