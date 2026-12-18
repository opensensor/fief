# Fief cryptographic hardening

## Token validation rollout

Fief signs access and password reset tokens with RS256. Both validators require the tenant issuer, signing key ID, subject, issue time and expiration. Derive the issuer from the tenant configuration. The two members domains share an issuer for the default tenant.

| Token | Acceptance policy |
| --- | --- |
| Password reset | Require the `fief-reset+jwt` type, exact `fief:reset` audience and a positive lifetime of at most 1,800 seconds. Verify the password fingerprint on submission. A conditional password update permits one winner even when submissions overlap. |
| Access | Require `at+jwt` for newly issued tokens. Allow previously issued untyped tokens with the access claim profile during transition. Require scope and permissions, one audience matching the authorized party, and a registered client in the current tenant. |
| ID | Relying parties validate ID tokens separately. Fief's access validator requires access-specific claims. |

Old reset links stop working. Request a new link from the branded forgot-password page. Template rendering corrects the old default one-hour statements. Check custom translations independently. Existing browser sessions and refresh tokens retain their existing policies.

After GitHub verifies the release, check the issuer and public key set on each members domain, login and reset form availability, and authentication error rates. Test password changes only with designated test accounts. Record aggregate outcomes without full URLs, tokens, passwords or signing material. Prefer a forward fix over reverting to a version that accepts undated reset links.

## Recommended next releases

1. **Signing key custody and rotation.** The tenant model currently holds a serialized signing JWK, and discovery publishes one public key. Introduce a tenant key registry with distinct key IDs, activation times and retirement times. Use a managed non-exportable signing key where supported. First publish both public keys. Allow time for client caches to refresh, then switch issuance. Retain verification for the longest outstanding token lifetime plus clock skew. Test cached discovery, rollback to the previous signer, and emergency revocation before retiring any key.
2. **Client compatibility.** Inventory configured access lifetimes and OAuth clients. Measure use of untyped access tokens and plain PKCE without recording secrets. Remove legacy acceptance after the last possible expiration. Require S256 for compatible clients and phase out plain PKCE. Test refresh rotation, revocation and client recovery on both members domains before shortening access lifetimes.
3. **Recovery and secret separation.** Prioritize passkeys for administrators and rehearse recovery. Version and separate token hash keys from verification-code keys. Support reads with the previous key during rotation. Do not rotate all secrets together. Evaluate revoking outstanding sessions and refresh grants after a password reset as a separate policy decision.
4. **Post-quantum readiness.** Inventory TLS terminators, signing providers, JWT libraries and client verification support. Evaluate standardized hybrid TLS at the edge in staging first. Keep changes to login signatures independent of TLS. Test ML-DSA support, public key and token sizes, proxy limits, latency and rollback in an isolated environment before proposing any production signing change.

## References

- [JWT validation and explicit typing, RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html#section-3)
- [OpenID Connect signing key rotation](https://openid.net/specs/openid-connect-core-1_0.html#RotateSigKeys)
- [OAuth security best practices, RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html)
- [OWASP password recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)
- [NIST FIPS 204, ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
