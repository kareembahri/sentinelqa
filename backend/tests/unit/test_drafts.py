"""Text saved from a scan must be storable in PostgreSQL (no NUL characters)."""

from worker.security.drafts import FindingDraft, clean_draft


def test_nul_characters_are_removed_everywhere() -> None:
    draft = FindingDraft(
        check_id="x", title="T\x00", category="c", severity="low", confidence="high",
        url="http://a/\x00", evidence={"excerpt": "HTTP\r\n\x00body", "list": ["a\x00"]},
        reproduction_steps="1\x00", remediation="r", verification_guidance="v", cwe=None, owasp_category=None,
    )
    cleaned = clean_draft(draft)
    assert cleaned.title == "T"
    assert cleaned.url == "http://a/"
    assert cleaned.evidence == {"excerpt": "HTTP\r\nbody", "list": ["a"]}
    assert "\x00" not in repr(cleaned)
    assert draft.title == "T\x00"  # the original draft is left unchanged
