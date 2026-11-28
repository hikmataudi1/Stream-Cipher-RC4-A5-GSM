"""Recover recognizable formatting mistakes without deleting unknown characters.

Keep behavior aligned with static/js/input_normalization.js and shared test fixtures.
Low-level parsers remain strict; every correction is reported at the API boundary.
"""
import re


def normalize_payload(source):
    payload = dict(source)
    warnings = []

    def warn(field, message):
        warnings.append({"field": field, "message": message})

    def hex_field(field, label):
        raw = payload.get(field)
        if not isinstance(raw, str):
            return
        tokens = re.split(r"[\s,:_\-]+", raw.strip())
        if not all(tokens):
            return
        cleaned = "".join(re.sub(r"^0x", "", token, flags=re.I) for token in tokens)
        if not cleaned or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
            return  # Unknown characters are never silently discarded.
        if any(not token or re.match(r"^0x", token, re.I) for token in tokens) or re.search(r"[\s,:_\-]", raw):
            warn(field, f"{label}: removed hex prefixes and separators.")
        if len(cleaned) % 2:
            cleaned = "0" + cleaned
            warn(field, f"{label}: added one leading 0 to complete the first byte.")
        payload[field] = cleaned.upper()

    algorithm = str(payload.get("algorithm", "")).strip().lower()
    if algorithm in ("a51", "a5/1", "a5-1") or (algorithm == "rc4" and payload.get("key_encoding") == "hex"):
        hex_field("key", "Key")
    if payload.get("input_format") == "hex":
        hex_field("plaintext", "Plaintext")
    if "ciphertext" in payload and payload.get("ciphertext_encoding", "hex") == "hex":
        hex_field("ciphertext", "Ciphertext")
    if payload.get("input_format") == "binary" and isinstance(payload.get("plaintext"), str):
        raw = payload["plaintext"]
        bits = re.sub(r"\s+", "", raw)
        if bits and re.fullmatch(r"[01]+", bits):
            if bits != raw:
                warn("plaintext", "Plaintext: removed whitespace between binary digits.")
            if algorithm == "rc4" and len(bits) % 8:
                count = 8 - len(bits) % 8
                bits = "0" * count + bits
                warn("plaintext", f"Plaintext: added {count} leading zero bits so RC4 can process whole bytes.")
            payload["plaintext"] = bits
    if payload.get("ciphertext_encoding") == "base64" and isinstance(payload.get("ciphertext"), str):
        raw = payload["ciphertext"]
        cleaned = re.sub(r"\s+", "", raw).replace("-", "+").replace("_", "/")
        if re.fullmatch(r"[A-Za-z0-9+/]+={0,}", cleaned):
            body = cleaned.rstrip("=")
            if len(body) % 4 != 1:
                fixed = body + "=" * ((-len(body)) % 4)
                if fixed != raw:
                    warn("ciphertext", "Ciphertext: normalized Base64 whitespace, URL-safe characters, or padding.")
                payload["ciphertext"] = fixed
    for field in ("count", "fn", "bit_length"):
        raw = payload.get(field)
        if isinstance(raw, str) and "_" in raw and re.fullmatch(r"(?:0[xX][0-9a-fA-F]+(?:_[0-9a-fA-F]+)*|[0-9]+(?:_[0-9]+)*)", raw.strip()):
            payload[field] = raw.strip().replace("_", "")
            warn(field, f"{field}: removed numeric digit separators.")
    return payload, warnings
