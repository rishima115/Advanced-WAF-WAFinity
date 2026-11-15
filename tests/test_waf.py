
import pytest
from app import app


@pytest.fixture
def client():
    app.config["TESTING"] = True

    with app.test_client() as client:
        yield client


def send_request(client, user_input):
    return client.post(
        "/check_request",
        json={"user_request": user_input}
    )


def test_legitimate_request(client):
    response = send_request(client, "Hello, how are you?")

    assert response.status_code == 200
    assert response.get_json()["status"] == "valid"


@pytest.mark.parametrize("payload", [
    "' OR '1'='1' --",
    "<script>alert(1)</script>",
    "%253Cscript%253Ealert(1)%253C%252Fscript%253E"
])
def test_malicious_requests(client, payload):
    response = send_request(client, payload)

    assert response.status_code == 200
    assert response.get_json()["status"] == "malicious"


def test_missing_json(client):
    response = client.post(
        "/check_request",
        data="invalid request",
        content_type="text/plain"
    )

    assert response.status_code == 400
    assert response.get_json()["status"] == "error"


def test_invalid_input_type(client):
    response = client.post(
        "/check_request",
        json={"user_request": 123}
    )

    assert response.status_code == 400
    assert response.get_json()["status"] == "error"

def test_detailed_xss_detection(client):
    response = send_request(client, "<script>alert(1)</script>")
    result = response.get_json()

    assert result["status"] == "malicious"
    assert result["category"] == "Cross-Site Scripting (XSS)"
    assert result["severity"] == "high"
    assert result["rule_id"] == "XSS_001"
    assert result["reason"]


def test_detailed_ssrf_detection(client):
    response = send_request(client, "https://127.0.0.1/admin")
    result = response.get_json()

    assert result["status"] == "malicious"
    assert result["category"] == "Server-Side Request Forgery (SSRF)"
    assert result["severity"] == "high"
    assert result["rule_id"] == "SSRF_001"


def test_valid_request_has_no_threat_details(client):
    response = send_request(client, "Hello, welcome!")

    result = response.get_json()

    assert result["status"] == "valid"
    assert result["category"] is None
    assert result["severity"] == "none"
    assert result["rule_id"] is None
def test_ssrf_ipv6_loopback(client):
    response = client.post(
        "/check_request",
        json={"user_request": "http://[::1]/admin"}
    )
    assert response.status_code == 200
    assert response.json["status"] == "malicious"


def test_ssrf_decimal_loopback(client):
    response = client.post(
        "/check_request",
        json={"user_request": "http://2130706433/admin"}
    )
    assert response.status_code == 200
    assert response.json["status"] == "malicious"


def test_ssrf_hexadecimal_loopback(client):
    response = client.post(
        "/check_request",
        json={"user_request": "http://0x7f000001/admin"}
    )
    assert response.status_code == 200
    assert response.json["status"] == "malicious"
def test_oversized_request(client):
    response = client.post(
        "/check_request",
        json={"user_request": "A" * 10001}
    )

    assert response.status_code == 413
    assert response.json["status"] == "error"
def test_total_request_body_limit(client):
    response = client.post(
        "/check_request",
        data="A" * (41 * 1024),
        content_type="application/json"
    )

    assert response.status_code == 413
    assert response.json["status"] == "error"