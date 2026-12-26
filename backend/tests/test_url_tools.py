import pytest

from app.services.url_tools import InvalidURL, classify_threat, normalize_url


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (" HTTPS://Example.COM:443/path#fragment ", "https://example.com/path"),
        ("http://example.com", "http://example.com/"),
        ("https://bücher.example/a b", "https://xn--bcher-kva.example/a%20b"),
        ("http://127.0.0.1:8080/test", "http://127.0.0.1:8080/test"),
        ("https://example.com/a%2Fb?next=a%26admin=1", "https://example.com/a%2Fb?next=a%26admin=1"),
        ("https://example.com/a%2520b", "https://example.com/a%2520b"),
    ],
)
def test_url_normalization(raw, expected):
    assert normalize_url(raw).value == expected


@pytest.mark.parametrize("url", ["ftp://example.com", "https://", "javascript:alert(1)", "https://user:pass@example.com", "https://example.com:99999"])
def test_invalid_urls(url):
    with pytest.raises(InvalidURL):
        normalize_url(url)


@pytest.mark.parametrize(
    ("stats", "classification"),
    [
        ({"malicious": 0, "suspicious": 0, "harmless": 10, "undetected": 5}, "Safe"),
        ({}, "Unknown"),
        ({"malicious": 1, "suspicious": 0, "harmless": 10, "undetected": 5}, "Suspicious"),
        ({"malicious": 0, "suspicious": 2, "harmless": 10, "undetected": 5}, "Suspicious"),
        ({"malicious": 2, "suspicious": 0, "harmless": 10, "undetected": 5}, "Malicious"),
    ],
)
def test_classification_rules(stats, classification):
    result, score, explanation = classify_threat(stats)
    assert result == classification
    assert 0 <= score <= 100
    assert classification in explanation or classification == "Unknown"

