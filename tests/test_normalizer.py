import pytest
from src.hybrid_waf.utils.request_normalizer import normalize_request


def test_double_encoded_xss():
    result = normalize_request("%253Cscript%253E")
    assert "<script>" in result["variants"]


def test_html_entity_decoding():
    result = normalize_request("&lt;script&gt;")
    assert "<script>" in result["variants"]


def test_unicode_normalization():
    result = normalize_request("ＡＢＣ")
    assert result["normalized"] == "ABC"


def test_malformed_percent_encoding():
    result = normalize_request("%ZZ")
    assert isinstance(result["normalized"], str)


def test_empty_input():
    result = normalize_request("")
    assert result["normalized"] == ""


def test_invalid_input_type():
    with pytest.raises(TypeError):
        normalize_request(123)
def test_request_exceeds_max_length():
    with pytest.raises(ValueError):
        normalize_request("A" * 10001)


def test_custom_max_length():
    result = normalize_request("Hello", max_length=10)
    assert result["normalized"] == "Hello"