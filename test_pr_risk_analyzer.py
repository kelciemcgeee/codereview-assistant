from pr_risk_analyzer import score_pull_request_file


def test_clean_module_scores_low_risk():
    code = """
def clamp(val: int, lo: int, hi: int) -> int:
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val
"""
    report = score_pull_request_file("utils/math_ext.py", code, has_companion_test=True)
    assert report.risk_tier == "LOW_RISK_APPROVE"
    assert report.security_findings == []
    assert report.max_cyclomatic_complexity == 3


def test_risky_module_triggers_high_risk_block():
    code = """
TOKEN = "ghp_1234567890abcdef123456"
def unsafe_fetch(conn, user_input):
    try:
        if user_input:
            for x in user_input:
                if x > 0:
                    conn.execute(f"DELETE FROM sessions WHERE id = {x}")
    except:
        pass
"""
    report = score_pull_request_file("auth/cleanup.py", code, has_companion_test=False)
    assert report.risk_tier == "HIGH_RISK_BLOCK"
    assert "UNPARAMETERIZED_SQL_INTERPOLATION" in report.security_findings
    assert report.bare_except_count == 1
