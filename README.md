# JWT Authentication Triage — Assignment 8

## Objective
Classify eight supplied JSON Web Tokens (JWTs) using the API policy in the assignment.

## Policy used
- Only `HS256` is accepted.
- Exercise signing key: the key supplied in the assignment.
- Issuer (`iss`) must be `https://login.pebble.example`.
- Audience (`aud`) must be `api.pebble.example`.
- `exp` is required and must be strictly greater than `1797328800`.
- `nbf` is optional; if present, it must be less than or equal to `1797328800`.
- Clock tolerance is zero.

## Files
- `jwt_verification.py` — complete Python verifier and the eight supplied exercise tokens.
- `report.md` — written explanation and token-by-token findings.
- `results.txt` — concise output and submission string.

## How to run
Python 3 is required. No third-party packages are needed.

```bash
python jwt_verification.py
```

The script decodes the JWT header and payload, verifies the HS256 HMAC signature, and checks the required claims.

## Important security note
This is an educational exercise implementation. Do not use handwritten JWT verification in a production API. Use a maintained JWT library, explicitly allow-list the algorithm, validate claims, and protect signing keys. The exercise key is included only because the assignment explicitly supplies it.
