
import logging
from pathlib import Path

from flask import Blueprint, request, jsonify

from src.hybrid_waf.utils.signature_checker import check_signature_detailed
from src.hybrid_waf.utils.request_normalizer import normalize_request
from src.hybrid_waf.utils.event_store import store_event


# Configure detection logger
Path("logs").mkdir(parents=True, exist_ok=True)

waf_logger = logging.getLogger("waf_detections")
waf_logger.setLevel(logging.INFO)

if not waf_logger.handlers:
    fh = logging.FileHandler("logs/detections.log", encoding="utf-8")
    fh.setLevel(logging.INFO)

    formatter = logging.Formatter(
        "%(asctime)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    fh.setFormatter(formatter)
    waf_logger.addHandler(fh)


proxy_bp = Blueprint("proxy", __name__)


@proxy_bp.route("/check_request", methods=["POST"])
def check_request():

    # Validate incoming JSON
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "status": "error",
            "message": "A valid JSON request body is required."
        }), 400

    user_input = data.get("user_request", "")
    uri = data.get("uri", user_input)
    get_data = data.get("get_data", "")
    post_data = data.get("post_data", "")

    # Validate input fields
    if not all(
        isinstance(value, str)
        for value in [user_input, uri, get_data, post_data]
    ):
        return jsonify({
            "status": "error",
            "message": "All request fields must be strings."
        }), 400

    # Step 1: Normalize all request components
    request_parts = {
        "user_request": user_input,
        "uri": uri,
        "get_data": get_data,
        "post_data": post_data
    }

    try:
        normalized_parts = {
            key: normalize_request(value)
            for key, value in request_parts.items()
        }

    except ValueError as error:
        return jsonify({
            "status": "error",
            "message": str(error)
        }), 413

    # Step 2: Detailed signature detection
    signature_results = []

    for result in normalized_parts.values():
        for variant in result["variants"]:
            signature_results.append(
                check_signature_detailed(variant)
            )

    # Find the first direct malicious detection
    malicious_result = next(
        (
            result for result in signature_results
            if result["status"] == "malicious"
        ),
        None
    )

    # Direct signature detection takes priority
    if malicious_result:

        store_event(
            status="malicious",
            detection_method="signature",
            category=malicious_result["category"],
            severity=malicious_result["severity"],
            rule_id=malicious_result["rule_id"],
            reason=malicious_result["reason"]
        )

        waf_logger.info(
            "Blocked request - signature detection - "
            f"{malicious_result['rule_id']} - "
            f"{malicious_result['category']}"
        )

        return jsonify({
            "status": "malicious",
            "detection_method": "signature",
            "category": malicious_result["category"],
            "severity": malicious_result["severity"],
            "reason": malicious_result["reason"],
            "rule_id": malicious_result["rule_id"],
            "message": "Malicious request detected. Access denied."
        })

    # Step 3: ML detection for suspicious or obfuscated requests
    obfuscated_detected = any(
        result["status"] == "obfuscated"
        for result in signature_results
    )

    if obfuscated_detected:

        from src.hybrid_waf.utils.preprocessor import extract_features
        from src.hybrid_waf.utils.ml_checker import check_ml_prediction

        # Preserve original feature inputs for model compatibility
        features = extract_features(uri, get_data, post_data)

        prediction = check_ml_prediction(features)

        final_status = "malicious" if prediction == 1 else "valid"

        ml_category = (
            "ML-classified suspicious request"
            if final_status == "malicious"
            else None
        )

        ml_severity = (
            "high" if final_status == "malicious"
            else "none"
        )

        ml_reason = (
            "The machine-learning model classified the extracted "
            "request features as malicious."
            if final_status == "malicious"
            else "The machine-learning model did not classify "
            "the extracted request features as malicious."
        )

        # Store ML detection event
        store_event(
            status=final_status,
            detection_method="machine_learning",
            category=ml_category,
            severity=ml_severity,
            reason=ml_reason
        )

        waf_logger.info(
            f"Request classified as {final_status} - ML detection"
        )

        return jsonify({
            "status": final_status,
            "detection_method": "machine_learning",
            "category": ml_category,
            "severity": ml_severity,
            "reason": ml_reason,
            "rule_id": None,
            "message": (
                "Suspicious request blocked."
                if final_status == "malicious"
                else "Request passed machine learning analysis."
            ),
            "features": features
        })

    # Step 4: Request passed all checks
    store_event(
        status="valid",
        detection_method="signature",
        category=None,
        severity="none",
        reason="No known detection rule was matched."
    )

    waf_logger.info("Request classified as valid")

    return jsonify({
        "status": "valid",
        "detection_method": "signature",
        "category": None,
        "severity": "none",
        "reason": "No known detection rule was matched.",
        "rule_id": None,
        "message": "Request passed security checks."
    })
