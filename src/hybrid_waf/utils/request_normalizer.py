
import html
import unicodedata
from urllib.parse import unquote


def normalize_request(
    user_input: str,
    max_decode_passes: int = 3,
    max_length: int = 10000
) -> dict:
    """
    Normalize HTTP request input to expose common encoding-based
    obfuscation techniques.

    Args:
        user_input: Original request input.
        max_decode_passes: Maximum decoding passes.
        max_length: Maximum allowed input length.

    Returns:
        Dictionary containing original input, normalized input,
        transformation variants, and applied transformations.
    """

    if not isinstance(user_input, str):
        raise TypeError("Request input must be a string")

    if len(user_input) > max_length:
        raise ValueError("Request input exceeds maximum allowed length")

    if max_decode_passes < 0:
        raise ValueError("max_decode_passes cannot be negative")

    original = user_input
    current = user_input

    variants = [original]
    transformations = []

    for _ in range(max_decode_passes + 1):
        before_pass = current

        # Unicode normalization
        current = unicodedata.normalize("NFKC", current)
        if current != before_pass:
            transformations.append("unicode_normalization")
            variants.append(current)

        # HTML entity decoding
        previous = current
        current = html.unescape(current)
        if current != previous:
            transformations.append("html_entity_decoding")
            variants.append(current)

        # URL decoding
        previous = current
        current = unquote(current, errors="replace")
        if current != previous:
            transformations.append("url_decoding")
            variants.append(current)

        if current == before_pass:
            break

    # Remove duplicate variants while preserving order
    variants = list(dict.fromkeys(variants))

    return {
        "original": original,
        "normalized": current,
        "variants": variants,
        "transformations": list(dict.fromkeys(transformations))
    }
