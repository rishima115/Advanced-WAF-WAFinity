import sys
import time
import tempfile
from pathlib import Path

# Add project root to Python's import path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import app
from src.hybrid_waf.utils import event_store


# Label: 1 = malicious, 0 = legitimate
TEST_CASES = [
    # Malicious requests
    ("1 UNION SELECT username, password FROM users", 1),
    ("' OR '1'='1' --", 1),
    ("1; DROP TABLE users", 1),
    ("SLEEP(5)", 1),
    ("WAITFOR DELAY '00:00:05'", 1),

    ("<script>alert(1)</script>", 1),
    ("<img src=x onerror=alert(1)>", 1),
    ("javascript:alert(1)", 1),
    ("document.cookie", 1),
    ("<iframe src='https://example.com'></iframe>", 1),
    ("%253Cscript%253Ealert(1)%253C%252Fscript%253E", 1),

    ("http://127.0.0.1/admin", 1),
    ("http://localhost:5000", 1),
    ("http://169.254.169.254/latest/meta-data/", 1),
    ("file:///etc/passwd", 1),
    ("gopher://127.0.0.1", 1),

    # Legitimate requests
    ("Hello, welcome to our website.", 0),
    ("AWS is a cloud computing platform.", 0),
    ("The internal dashboard is available.", 0),
    ("Please enter your name and email.", 0),
    ("The HTML page contains a div element.", 0),
    ("My access token has expired.", 0),
    ("https://example.com/docs", 0),
    ("SELECT your preferred option from the menu.", 0),
    ("The script explains the workflow.", 0),
    ("127.0.0.1 is shown in a networking tutorial.", 0),
    ("Our server uses localhost for local development.", 0),

    # Additional SQL Injection tests
    ("UNION ALL SELECT email, password FROM accounts", 1),
    ("1 OR 1=1", 1),
    ("benchmark(1000000, MD5('test'))", 1),

    # Additional XSS tests
    ("<svg onload=alert(1)>", 1),
    ("<script>alert(document.cookie)</script>", 1),
    ("&lt;script&gt;alert(1)&lt;/script&gt;", 1),
    ("%3Cscript%3Ealert(1)%3C%2Fscript%3E", 1),

    # Additional SSRF tests
    ("http://[::1]/admin", 1),
    ("http://2130706433/admin", 1),
    ("http://0x7f000001/admin", 1),

    # Additional legitimate requests
    ("I am learning about SQL injection prevention.", 0),
    ("The JavaScript tutorial covers event listeners.", 0),
    ("SVG images are useful for responsive websites.", 0),
    ("Our application uses HTTPS for secure communication.", 0),
    ("The server configuration documentation is available.", 0),
    ("The SELECT statement retrieves database records.", 0),
    ("HTML forms collect user information.", 0),
    ("The localhost environment is used for development.", 0),
        # Additional independent SQL injection cases
    ("admin' --", 1),
    ("1; DELETE FROM users", 1),
    ("SELECT * FROM users WHERE id=1", 0),

    # Additional XSS cases
    ("<body onload=alert(1)>", 1),
    ("<a href='javascript:alert(1)'>click</a>", 1),
    ("This page contains a script explaining Python.", 0),

    # Additional SSRF cases
    ("http://192.168.1.10/admin", 1),
    ("http://10.0.0.5/internal", 1),
    ("https://example.com/api/docs", 0),

    # Additional benign cases
    ("My username is admin", 0),
    ("The database stores customer information.", 0),
    ("I am learning about web application security.", 0),

]


def evaluate():
    app.config["TESTING"] = True

    # Use a temporary database so evaluation does not
    # add test records to the application's real database.
    with tempfile.TemporaryDirectory() as temp_dir:
        event_store.DB_PATH = Path(temp_dir) / "evaluation.db"

        true_positive = 0
        true_negative = 0
        false_positive = 0
        false_negative = 0

        total_time = 0

        with app.test_client() as client:
            for request_text, actual_label in TEST_CASES:
                start = time.perf_counter()

                response = client.post(
                    "/check_request",
                    json={"user_request": request_text}
                )

                elapsed = time.perf_counter() - start
                total_time += elapsed

                if response.status_code != 200:
                    print("Request failed:", request_text)
                    continue

                result = response.get_json()
                predicted_label = (
                    1 if result.get("status") == "malicious" else 0
                )

                if actual_label == 1 and predicted_label == 1:
                    true_positive += 1
                elif actual_label == 0 and predicted_label == 0:
                    true_negative += 1
                elif actual_label == 0 and predicted_label == 1:
                    false_positive += 1
                else:
                    false_negative += 1

                print(
                    f"Actual: {actual_label} | "
                    f"Predicted: {predicted_label} | "
                    f"Status: {result.get('status')} | "
                    f"Input: {request_text}"
                )

        total = (
            true_positive + true_negative
            + false_positive + false_negative
        )

        accuracy = (
            (true_positive + true_negative) / total
            if total else 0
        )

        precision = (
            true_positive / (true_positive + false_positive)
            if true_positive + false_positive else 0
        )

        recall = (
            true_positive / (true_positive + false_negative)
            if true_positive + false_negative else 0
        )

        f1_score = (
            2 * precision * recall / (precision + recall)
            if precision + recall else 0
        )

        false_positive_rate = (
            false_positive / (false_positive + true_negative)
            if false_positive + true_negative else 0
        )

        average_time = total_time / total if total else 0

        print("\n========== WAF EVALUATION RESULTS ==========")
        print("Total test cases:", total)
        print("True Positives:", true_positive)
        print("True Negatives:", true_negative)
        print("False Positives:", false_positive)
        print("False Negatives:", false_negative)

        print(f"\nAccuracy: {accuracy * 100:.2f}%")
        print(f"Precision: {precision * 100:.2f}%")
        print(f"Recall: {recall * 100:.2f}%")
        print(f"F1-score: {f1_score * 100:.2f}%")
        print(
            f"False Positive Rate: "
            f"{false_positive_rate * 100:.2f}%"
        )
        print(f"Average Response Time: {average_time * 1000:.3f} ms")


if __name__ == "__main__":
    evaluate()
