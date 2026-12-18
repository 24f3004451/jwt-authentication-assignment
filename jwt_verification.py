"""
JWT Authentication Triage — Assignment 8

Educational verifier for the eight supplied exercise tokens.
Uses only Python's standard library.

IMPORTANT:
- The secret below is the exercise key supplied in the assignment.
- Do not use this example verifier as production authentication code.
- In production, use a maintained JWT library and secure key management.
"""

import base64
import hashlib
import hmac
import json

SECRET = b"pebble-l6bhppq8t5fkjrglp91d4rc16t8ler"
NOW = 1797328800  # 2026-12-15T10:00:00Z
EXPECTED_ISSUER = "https://login.pebble.example"
EXPECTED_AUDIENCE = "api.pebble.example"

TOKENS = [
    # Token 1
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLnBlYmJsZS5leGFtcGxlIiwic3ViIjoidXNlci11bGMzMCIsImF1ZCI6ImFwaS5wZWJibGUuZXhhbXBsZSIsImlhdCI6MTc5NzMyNjM3OSwiZXhwIjoxNzk3MzM0MjIxfQ._nH5qwA3qOxDUDGXPnpco5xN9iNqdJOkHEdB8UoR3_k",
    # Token 2
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLnBlYmJsZS5leGFtcGxlIiwic3ViIjoidXNlci1oeXI4by1hZG1pbiIsImF1ZCI6ImFwaS5wZWJibGUuZXhhbXBsZSIsImlhdCI6MTc5NzMyNzAzOSwiZXhwIjoxNzk3MzMzNTYxLCJyb2xlIjoiYWRtaW4ifQ._glQsfxld94neWVzqGFhyrGizg6p5ZZLI34H7e0i6bI",
    # Token 3
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLnBlYmJsZS5leGFtcGxlIiwic3ViIjoidXNlci00MDN6ciIsImF1ZCI6ImFwaS5wZWJibGUuZXhhbXBsZSIsImlhdCI6MTc5NzMyNzk3NywiZXhwIjoxNzk3MzMyNjIzfQ.dq04dnIqmQXXBsA8Zr8vOX77qPaRkb0IX6D3qQ_Ps9U",
    # Token 4
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLnBlYmJsZS5leGFtcGxlIiwic3ViIjoidXNlci1hOWM5OCIsImF1ZCI6ImFwaS5wZWJibGUuZXhhbXBsZSIsImlhdCI6MTc5NzMyNTg5MiwiZXhwIjoxNzk3MzI2NDkyfQ.G4Qc2VC-DhOtUV854QFE63LGin5sII0Zcr6PBsGslSQ",
    # Token 5
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLmFudmlsLmV4YW1wbGUiLCJzdWIiOiJ1c2VyLWZjMDh3IiwiYXVkIjoiYXBpLnBlYmJsZS5leGFtcGxlIiwiaWF0IjoxNzk3MzI2NjY0LCJleHAiOjE3OTczMzM5MzZ9.SYRMAOxKgBcbplqyxbx1GPRm9egbpa0paNNRz7Ux3G4",
    # Token 6
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLnBlYmJsZS5leGFtcGxlIiwic3ViIjoidXNlci10cHE0OCIsImF1ZCI6ImFwaS5wZWJibGUuZXhhbXBsZSIsImlhdCI6MTc5NzMyNjk3OCwiZXhwIjoxNzk3MzMzNjIyLCJuYmYiOjE3OTczMzA2MjJ9.jYs88kxNy7HXqUxaB2O79x2RAP2jVaDR5VSBdrBcShU",
    # Token 7
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLnBlYmJsZS5leGFtcGxlIiwic3ViIjoidXNlci1lYnNibyIsImF1ZCI6ImFwaS5wZWJibGUuZXhhbXBsZSIsImlhdCI6MTc5NzMyNjgwNn0.dlRtAE1ih9mcL8woN7YKzHvaxxBV2fBzRXdP9na9O3o",
    # Token 8
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2xvZ2luLmFudmlsLmV4YW1wbGUiLCJzdWIiOiJ1c2VyLTA4ejl6IiwiYXVkIjoiYXBpLnBlYmJsZS5leGFtcGxlIiwiaWF0IjoxNzk3MzI3NTk0LCJleHAiOjE3OTczMzMwMDZ9.E66BaVjiNY6PewGeiLvPcALbOVJTfa7eJpg9DzirKME",
]

def b64url_decode(segment):
    """Decode a Base64URL JWT segment, restoring omitted padding."""
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded)

def classify_token(token):
    """
    Return the assignment's required label for one supplied JWT.
    The exercise guarantees exactly one issue (or none) per token.
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return "bad_signature"

        header_segment, payload_segment, signature_segment = parts
        header = json.loads(b64url_decode(header_segment))
        payload = json.loads(b64url_decode(payload_segment))

        algorithm = header.get("alg")
        if algorithm == "none":
            return "alg_none"
        if algorithm != "HS256":
            return "bad_signature"  # No other algorithm is permitted.

        # Verify HMAC-SHA256 over the original encoded header.payload.
        signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
        expected_signature = hmac.new(
            SECRET, signing_input, hashlib.sha256
        ).digest()
        actual_signature = b64url_decode(signature_segment)

        if not hmac.compare_digest(expected_signature, actual_signature):
            return "bad_signature"

        if payload.get("iss") != EXPECTED_ISSUER:
            return "wrong_issuer"

        if payload.get("aud") != EXPECTED_AUDIENCE:
            return "wrong_audience"

        if "exp" not in payload:
            return "missing_exp"

        if payload["exp"] <= NOW:
            return "expired"

        if "nbf" in payload and payload["nbf"] > NOW:
            return "not_yet_valid"

        return "valid"

    except (ValueError, TypeError, KeyError, UnicodeDecodeError, json.JSONDecodeError):
        return "bad_signature"

def main():
    results = []
    for number, token in enumerate(TOKENS, start=1):
        result = classify_token(token)
        results.append(result)
        print(f"Token {number}: {result}")

    print("\nSubmission line:")
    print(" ".join(results))

if __name__ == "__main__":
    main()
