import pytest

from app.services.licensing import LicensingError, parse_duration


@pytest.mark.parametrize(
    ("raw", "seconds"),
    [("30m", 1800), ("12h", 43200), ("7d", 604800), (" 2H ", 7200)],
)
def test_parse_duration(raw, seconds):
    delta, permanent = parse_duration(raw)
    assert permanent is False
    assert delta.total_seconds() == seconds


@pytest.mark.parametrize("raw", ["perm", "permanent", "lifetime"])
def test_parse_permanent_duration(raw):
    delta, permanent = parse_duration(raw)
    assert delta is None
    assert permanent is True


@pytest.mark.parametrize("raw", ["", "0d", "-2h", "forever", "5w"])
def test_parse_duration_rejects_invalid_values(raw):
    with pytest.raises(LicensingError):
        parse_duration(raw)
