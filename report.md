# Assignment 8 — Triage Eight JWTs

## 1. Aim
The aim is to decide whether each supplied JWT satisfies the API's authentication policy. Decoding a JWT only reveals its contents; signature verification and claim validation determine whether the API should trust and accept it.

## 2. API policy
The verifier uses the following fixed exercise settings:

| Setting | Required value |
|---|---|
| Algorithm | `HS256` |
| Issuer (`iss`) | `https://login.pebble.example` |
| Audience (`aud`) | `api.pebble.example` |
| Expiration (`exp`) | Required and greater than `1797328800` |
| Not-before (`nbf`) | Optional; if present, no later than `1797328800` |
| Current time | `1797328800` (`2026-12-15T10:00:00Z`) |
| Clock tolerance | 0 seconds |

## 3. Method
1. Split each JWT into its header, payload, and signature segments.
2. Base64URL-decode the header and payload to inspect their JSON claims.
3. Reject `alg: none`; accept only the policy's `HS256` algorithm.
4. Recompute the HMAC-SHA256 signature over the original encoded `header.payload` using the exercise key, then compare it with the supplied signature.
5. Check the issuer and audience against the exact required strings.
6. Confirm that `exp` exists and is later than the fixed current time.
7. If `nbf` exists, confirm that it is not later than the fixed current time.

## 4. Results

| Token | Classification | Reason |
|---:|---|---|
| 1 | `valid` | HS256 signature and all required claims pass. |
| 2 | `bad_signature` | Recomputed HS256 signature does not match the supplied signature. |
| 3 | `valid` | HS256 signature and all required claims pass. |
| 4 | `expired` | `exp = 1797326492`, which is earlier than `1797328800`. |
| 5 | `wrong_issuer` | Actual issuer is `https://login.anvil.example`, not the required Pebble issuer. |
| 6 | `not_yet_valid` | `nbf = 1797330622`, which is later than `1797328800`. |
| 7 | `missing_exp` | The payload does not contain the required `exp` claim. |
| 8 | `wrong_issuer` | Actual issuer is `https://login.anvil.example`, not the required Pebble issuer. |

## 5. Final answer
In token order, the required classifications are:

```text
valid bad_signature valid expired wrong_issuer not_yet_valid missing_exp wrong_issuer
```

## 6. Conclusion
A JWT must not be accepted merely because its payload looks correct. The API must verify the signature with the permitted algorithm and key, then validate the issuer, audience, expiration, and optional not-before claim. In particular, a valid signature does not override an expired token or an untrusted issuer.

## 7. Reproducibility
Run `python jwt_verification.py` with Python 3. The script uses only the Python standard library and prints the eight classifications and the final submission line.
