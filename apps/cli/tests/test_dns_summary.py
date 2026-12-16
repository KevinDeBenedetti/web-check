"""The /api/quick/dns result reads the same in the terminal and in the saved report."""

import pytest
from cli.commands.check import _display_check_report, _step_hints
from cli.report import (
    _step_detail,
    dns_addresses,
    dns_http_status,
    dns_summary,
    generate_markdown_report,
)


@pytest.mark.parametrize(
    ("data", "summary"),
    [
        ({"resolvable": True, "addresses": ["192.0.2.1"], "http_status": 200}, "HTTP 200"),
        (
            {"resolvable": True, "addresses": ["192.0.2.1"], "http_status": None},
            "resolves, no HTTPS",
        ),
        ({"resolvable": False, "addresses": [], "http_status": None}, "unresolvable"),
        ({}, ""),
    ],
    ids=["answers over HTTPS", "resolves without HTTPS", "does not resolve", "no data"],
)
def test_the_check_command_and_the_report_summarize_dns_alike(data: dict, summary: str) -> None:
    assert dns_summary(data) == summary
    assert _step_detail({"_step": "dns", "data": data}) == summary
    assert _step_hints("dns", {"status": "success", "data": data}).startswith(summary)


def test_addresses_are_joined_or_not_available() -> None:
    assert dns_addresses({"addresses": ["192.0.2.1", "2001:db8::1"]}) == "192.0.2.1, 2001:db8::1"
    assert dns_addresses({"addresses": []}) == "N/A"
    assert dns_addresses({}) == "N/A"


@pytest.mark.parametrize(
    ("http_status", "shown"),
    [(200, "200"), (None, "N/A")],
    ids=["answers over HTTPS", "no HTTPS answer"],
)
def test_the_http_status_reads_the_same_in_the_check_panel_and_the_report(
    http_status: int | None, shown: str, capsys: pytest.CaptureFixture[str]
) -> None:
    data = {"domain": "example.com", "resolvable": True, "addresses": ["192.0.2.1"]}
    data["http_status"] = http_status
    step = {"_step": "dns", "_label": "DNS", "status": "success", "duration_ms": 1, "data": data}

    assert dns_http_status(data) == shown
    assert f"| HTTP Status | `{shown}` |" in generate_markdown_report("https://example.com", [step])
    _display_check_report("https://example.com", [step])
    assert f"HTTP Code:  {shown}" in capsys.readouterr().out


def test_a_missing_http_status_is_not_available() -> None:
    assert dns_http_status({}) == "N/A"
