# WAFinity 2.0 – Enhanced Hybrid Web Application Firewall

**WAFinity 2.0** is an enhanced Web Application Firewall (WAF) that analyses submitted HTTP request data to identify potentially malicious activity. It combines signature-based threat detection with machine-learning-assisted analysis, request normalization, and security event monitoring.

The project extends the original WAFinity implementation with improved detection rules, protection against encoding-based obfuscation, SSRF detection, structured security logging, and an interactive dashboard.

## Key Features

- **Signature-Based Detection:** Identifies common SQL injection and Cross-Site Scripting (XSS) patterns.
- **Machine-Learning-Assisted Detection:** Uses an existing trained ML model to analyse suspicious, obfuscated requests.
- **Advanced Request Normalization:** Handles URL encoding, double encoding, HTML entities, and Unicode normalization.
- **SSRF Detection:** Identifies localhost, loopback, private, link-local, reserved, and cloud metadata IP destinations.
- **Alternative IP Representation Detection:** Supports standard IPv4/IPv6, decimal IPv4, and hexadecimal IPv4 representations.
- **Explainable Detection Results:** Returns threat category, severity, detection rule ID, and an explanation.
- **Security Event Logging:** Stores detection events in an SQLite database without storing raw request payloads.
- **Interactive Security Dashboard:** Displays request statistics, attack categories, severity distribution, and recent events.
- **Input Validation and Request Size Limits:** Handles invalid input and oversized requests.
- **Automated Testing and Evaluation:** Includes unit/API tests and a custom evaluation script.

## How It Works

Incoming request data is validated and normalized before being inspected by the detection pipeline.

1. The Flask application receives submitted request data.
2. Input validation checks the request structure and data types.
3. The normalization module decodes supported encodings and generates request variants.
4. The signature engine checks the original and normalized variants against detection rules.
5. Suspicious obfuscated inputs can be passed to the existing ML model for additional analysis.
6. Detection results are classified and returned with relevant threat details.
7. Security events are recorded in SQLite and displayed on the dashboard.

## System Architecture

```text
          Incoming Request Data
                    |
                    v
             Flask Application
                    |
                    v
             Input Validation
                    |
                    v
           Request Normalization
                    |
                    v
          Signature-Based Detection
                    |
             +------+------+
             |             |
          Detected      Not Detected
             |             |
             |       Obfuscation Check
             |             |
             |        +----+----+
             |        |         |
             |       Yes        No
             |        |         |
             |    ML Analysis   |
             |        |         |
             +--------+---------+
                      |
                      v
             Detection Response
                      |
              +-------+-------+
              |               |
              v               v
         SQLite Logging   Flask Response
              |
              v
       Security Dashboard
```

## Detection Categories

| Category | Examples |
|---|---|
| SQL Injection | UNION SELECT, always-true conditions, DROP TABLE, DELETE FROM, time-based SQL patterns |
| Cross-Site Scripting | Script tags, event handlers, JavaScript URLs, cookie access |
| SSRF | Localhost, loopback, private IPs, cloud metadata addresses |
| Obfuscation | URL encoding, double encoding, HTML entities, Unicode transformations |
| Unsafe Protocols | `file://`, `gopher://` |

*Note: Detection is based on implemented rules and the existing ML model. This is an educational project and is not a substitute for a production WAF or a complete security gateway.*

## Tech Stack

| Technology | Purpose |
|---|---|
| Python | Core application and detection logic |
| Flask | Web application and API |
| Regular Expressions | Signature-based threat detection |
| Scikit-learn / Existing ML model | Machine-learning-assisted request analysis |
| SQLite | Security event storage |
| HTML, CSS | Frontend and dashboard |
| JavaScript | Dashboard data loading and updates |
| pytest | Automated testing |
| Git and GitHub | Version control |

## Project Structure

```text
Advanced-WAF-WAFinity/
│
├── app.py
├── requirements.txt
│
├── src/
│   └── hybrid_waf/
│       ├── models/
│       │   └── ml_model.pkl
│       │
│       ├── routes/
│       │   ├── main.py
│       │   └── proxy.py
│       │
│       └── utils/
│           ├── event_store.py
│           ├── ml_checker.py
│           ├── preprocessor.py
│           ├── request_normalizer.py
│           └── signature_checker.py
│
├── tests/
│   ├── test_waf.py
│   └── test_normalizer.py
│
├── scripts/
│   └── evaluate_waf.py
│
├── templates/
│   ├── index.html
│   ├── home.html
│   └── dashboard.html
│
├── logs/
│   ├── waf_events.db
│   └── detections.log
│
└── output-screenshots/
```

## Evaluation Results

The WAF was evaluated using a manually curated dataset containing 57 malicious and benign request examples.

| Metric | Result |
|---|---:|
| Total test cases | 57 |
| True Positives | 32 |
| True Negatives | 25 |
| False Positives | 0 |
| False Negatives | 0 |
| Accuracy | 100% |
| Precision | 100% |
| Recall | 100% |
| F1-score | 100% |
| False Positive Rate | 0% |
| Average Response Time | 25.033 ms |

**Automated testing:** 22 tests passed.

These results apply only to the current manually curated evaluation dataset and test environment. They should not be interpreted as guaranteed real-world detection performance.

To run the evaluation:

```powershell
.\venv\Scripts\python.exe scripts\evaluate_waf.py
```

To run the automated tests:

```powershell
.\venv\Scripts\python.exe -m pytest -v
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/rishima115/Advanced-WAF-WAFinity.git
cd Advanced-WAF-WAFinity
```

### 2. Create a virtual environment

**Windows PowerShell:**

```powershell
python -m venv venv
```

### 3. Install dependencies

```powershell
.\venv\Scripts\python.exe -m pip install -r requirements.txt
```

### 4. Run the application

```powershell
.\venv\Scripts\python.exe app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

The security dashboard is available at:

```text
http://127.0.0.1:5000/dashboard
```

## Future Improvements

- Expand the detection dataset using independently sourced attack and benign samples.
- Improve ML evaluation and validate the model against unseen data.
- Add DNS resolution and rebinding-aware SSRF protections.
- Introduce request forwarding and deployment as a properly configured reverse proxy.
- Improve detection performance against more complex encoding and evasion techniques.

## License

See the repository's LICENSE file for licensing information.
