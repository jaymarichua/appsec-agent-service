import time
from pathlib import Path

from appsec_agent_service.state import StateStore


def test_totals_save_survives_reopen(tmp_path: Path) -> None:
    path = tmp_path / "state.sqlite3"
    store = StateStore(path)
    store.totals_save({"calls": 4, "quoted_usd": 0.002, "collected_usd": 0.0})
    store.close()
    store = StateStore(path)
    loaded = store.totals_load()
    assert loaded["calls"] == 4
    assert loaded["quoted_usd"] == 0.002
    assert loaded["collected_usd"] == 0.0
    store.close()


def test_allowance_add_never_goes_negative(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.sqlite3")
    assert store.allowance_add("key:a", "2026-12-29", 1) == 1
    assert store.allowance_add("key:a", "2026-12-29", 1) == 2
    assert store.allowance_add("key:a", "2026-12-29", -1) == 1
    assert store.allowance_add("key:a", "2026-12-29", -5) == 0
    store.close()


def test_rate_check_records_and_rejects(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.sqlite3")
    now = time.time()
    allowed, remaining, retry = store.rate_check("p:a", now, 60, 2, False)
    assert allowed and remaining == 1 and retry == 0
    allowed, remaining, retry = store.rate_check("p:a", now + 0.1, 60, 2, False)
    assert allowed and remaining == 0
    allowed, remaining, retry = store.rate_check("p:a", now + 0.2, 60, 2, False)
    assert not allowed and remaining == 0 and retry >= 1
    store.close()


def test_quote_issue_drops_expired_unpaid_quotes(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.sqlite3")
    now = time.time()
    store.quote_issue(
        {
            "quote_id": "q_old",
            "caller": "key:a",
            "tool": "review_diff",
            "amount_usd": 0.001,
            "amount": "0.001000",
            "expires": int(now) - 10,
            "sig": "a" * 32,
            "settled": False,
        },
        now - 20,
    )
    store.quote_issue(
        {
            "quote_id": "q_new",
            "caller": "key:a",
            "tool": "review_diff",
            "amount_usd": 0.001,
            "amount": "0.001000",
            "expires": int(now) + 900,
            "sig": "b" * 32,
            "settled": False,
        },
        now,
    )
    assert store.quote_get("q_old") is None
    opened = store.quote_open("key:a", "review_diff", now)
    assert opened is not None and opened["quote_id"] == "q_new"
    store.close()


def test_transaction_rolls_back_on_error(tmp_path: Path) -> None:
    store = StateStore(tmp_path / "state.sqlite3")
    try:
        with store.transaction() as db:
            db.execute("INSERT INTO meta (k, v) VALUES ('x', '1')")
            raise RuntimeError("boom")
    except RuntimeError:
        pass
    assert store.get_meta("x") is None
    store.close()
