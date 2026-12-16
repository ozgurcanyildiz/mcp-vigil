def test_html_report_escapes_evidence(tmp_path):
    from mcp_vigil.html_report import render_html
    from mcp_vigil.models import Finding, Severity

    f = Finding(
        "V202",
        Severity.HIGH,
        "Instructions aimed at the model",
        "m",
        "srv",
        "tool:x.description",
        "cfg",
        "<script>alert(1)</script>",
    )
    html = render_html([f], [], 1)
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert "V202" in html and html.startswith("<!DOCTYPE html>")
