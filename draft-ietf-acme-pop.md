---
title: "Automated Certificate Management Environment (ACME) Extension for Proof-of-Possession"
abbrev: "ACME PoP Challenge"
category: std
submissionType: IETF
docname: draft-ietf-acme-pop-latest
ipr: trust200902
updates: RFC 8555
area: "Security"
workgroup: "Automated Certificate Management Environment"
keyword:
 - acme
 - proof of possession
 - public key
 - certificate issuance
venue:
  group: "Automated Certificate Management Environment"
  type: "Working Group"
  mail: "acme@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/acme/"
  github: "ietf-wg-acme/draft-ietf-acme-pop"

author:
  -
   name: "Feng Geng"
   org: "Yinwang Intelligent Technology"
   email:
     - "gengfeng@yinwang.com"
     - "507069@qq.com"
  -
   name: "Panyu Wu"
   org: "Huawei Technologies"
   email: "wupanyu3@huawei.com"
  -
   name: "Liang Xia"
   org: "Huawei Technologies"
   email: "frank.xialiang@huawei.com"
  -
   name: "Xin Chen"
   org: TrustAsia
   email: "palos.chen@trustasia.com"


normative:
  RFC4086:
  RFC7515:
  RFC7518:
  FIPS-203:
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf
    title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard"
    date: 2024-08-13
    author:
      org: National Institute of Standards and Technology (NIST)
    seriesinfo:
      FIPS: "203"
  FIPS-204:
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
    title: "Module-Lattice-Based Digital Signature Standard"
    date: 2024-08-13
    author:
      org: National Institute of Standards and Technology (NIST)
    seriesinfo:
      FIPS: "204"
  FIPS-205:
    target: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf
    title: "Stateless Hash-Based Digital Signature Standard"
    date: 2024-08-13
    author:
      org: National Institute of Standards and Technology (NIST)
    seriesinfo:
      FIPS: "205"
  X.690:
    target: https://www.itu.int/rec/T-REC-X.690
    title: "Information technology - ASN.1 encoding rules: Specification of Basic Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)"
    date: 2021-02-13
    author:
      org: ITU-T
    seriesinfo:
      ITU-T: "X.690"
  P1363:
    target: https://doi.org/10.1109/IEEESTD.2000.92292
    title: "IEEE Standard Specifications for Public-Key Cryptography"
    date: 2000
    author:
      org: IEEE
    seriesinfo:
      IEEE: "Std 1363-2000"
      DOI: "10.1109/IEEESTD.2000.92292"




informative:
  RFC7800:
  RFC8747:
  RFC9449:
  RFC9810:
  I-D.ietf-acme-profiles:
  I-D.ietf-cose-cbor-encoded-cert:
  I-D.ietf-acme-device-attest:
  I-D.ietf-acme-rats:
  I-D.ietf-lamps-pq-composite-kem:


--- abstract

The Automated Certificate Management Environment (ACME) protocol {{!RFC8555}} requires a PKCS#10 Certificate Signing Request (CSR) at the finalization stage. This document defines an optional extension that allows a client to prove possession of a private key directly, without constructing a CSR. The extension is motivated by use cases where the CSR-based flow is problematic: KEM-only keys that cannot generate self-signatures, resource-constrained devices that benefit from reduced encoding overhead, and issuance models where the certificate is constructed from order and profile data (e.g., via the ACME Profiles extension {{I-D.ietf-acme-profiles}}) rather than a client-generated CSR.

In the "newOrder" request, the client declares the public key by including an `spki` identifier type, where the identifier's value is the Base64URL-encoded canonical SubjectPublicKeyInfo. The server creates a dedicated authorization for this `spki` identifier containing a `pop-01` challenge. The client responds with a proof binding the key to the exact raw bytes of the `newOrder` request (`newOrderHash`). This binding prevents a malicious proxy from swapping certificate requests between orders, ensuring the Proof-of-Possession is bound to the specific order context. Once all authorizations are valid, the client may finalize the order (or the server may auto-finalize, if it advertises this capability). The extension is additive and strictly optional: clients and servers that do not support it continue to use the standard CSR-based flow.

--- middle

# Introduction {#introduction}

## Background and Motivation {#background-and-motivation}

In the current ACME flow {{!RFC8555}}, the applicant submits a PKCS#10 {{?RFC2986}} CSR at the finalization stage. The CSR carries both the certificate public key and a self-signature over the CSR contents. For a signature-capable key, verification of that self-signature demonstrates possession of the corresponding private key. A KEM-only key cannot create such a signature.

**The core principle underlying this extension is that the order is the authoritative source of client-declared certificate parameters.** All information that the client contributes to the certificate, identifiers and public key alike, is declared in the order. The remaining certificate fields (subject, validity period, key usage, etc.) are determined by CA policy and any applicable certificate profile.

This principle is embodied as an **optional** extension to ACME. The existing CSR-based flow remains fully supported and unchanged; clients and servers that do not need CSR-less issuance simply ignore the extension. It addresses several distinct challenges in current ACME deployments:

- **KEM-only keys:** Key-encapsulation mechanisms (such as ML-KEM {{FIPS-203}}) cannot produce digital signatures. The `pop-01` challenge provides a direct ACME proof for such keys.
- **Resource-constrained devices:** Constructing a valid PKCS#10 CSR requires additional ASN.1 structures and signing logic. Avoiding this work can reduce code complexity for constrained clients, while still carrying the certificate public key as a DER-encoded SubjectPublicKeyInfo.
- **Compact certificate encodings:** C509 certificates {{I-D.ietf-cose-cbor-encoded-cert}} provide a compact CBOR encoding. The CSR-less flow complements C509 by removing the client-side ASN.1/DER encoding step from the certificate request process.

## Scope {#scope}

This document defines:

- A new **`spki` identifier type**. Its value is the Base64URL encoding (without padding) of the canonical DER-encoded SubjectPublicKeyInfo (SPKI) defined in {{!RFC5280}}. The public key itself is the identifier.
- A new **`pop-01` challenge type** that is placed exclusively in the authorization for the `spki` identifier. The challenge contains either a popNonce (for signature keys) or a challenge_ciphertext (for KEM keys).
- Two proof-of-possession modes within the pop-01 challenge: one for signature keys and the other for KEM keys.
- A mechanism to bind the PoP proof to the raw bytes of the `newOrder` request (`newOrderHash`) to prevent client-side MITM attacks.
- A finalization stage that accepts an empty JSON object when **all authorizations** are valid.
- An optional `autofinalize` capability to streamline the state machine.

The `spki` identifier is a protocol-level marker; it is not a certificate identifier and is not encoded in the issued certificate. It does not represent a resource to be bound to the issued certificate. Its sole purpose is to trigger the creation of a dedicated `spki` authorization. Identifier-control validation (for DNS names, email addresses, etc.) continues to be performed by existing ACME challenge types. The `pop-01` challenge solely proves private key possession. **This extension does not modify or replace any existing challenge type.**

## Relationship to Other ACME Extensions {#relationship-to-other-acme-extensions}

This extension is part of a broader evolution of the ACME protocol toward a model where **the order is the authoritative source of client-declared certificate parameters**:

- **Certificate Profiles (draft-ietf-acme-profiles):** Profiles lets a client specify a certificate profile in `newOrder`. The `spki` authorization composes with Profiles: an order may carry both a `profile` and an `spki` identifier, with the CA using the validated public key as the certificate public key under the requested profile.
- **Device Attestation (draft-ietf-acme-device-attest):** Device attestation establishes a device's identity and trusted state; the `spki` authorization proves possession of the certificate key. When CA policy requires both, they are separate authorizations, and both must be `valid` before the order becomes `ready`.
- **Short-Term, Automatically Renewed (STAR) Certificates ({{!RFC8739}}):** STAR issues short-lived certificates that the CA renews automatically. The `spki` authorization extends this by also removing the bootstrap CSR, enabling a fully CSR-less flow.
- **Renewal Information (ARI, {{?RFC9773}}):** ARI lets the server suggest renewal timing, complementing the `spki` authorization's goal.

## Protocol Overview {#protocol-overview}

The following diagram provides a high-level overview of the `pop-01` protocol interaction, incorporating the order hash binding and autofinalize mechanisms:

~~~
CLIENT                                            SERVER
|                                                    |
|--- (0) GET /directory ---------------------------->|
|<-- meta.popSupported = true -----------------------|
|                                                    |
|--- (1) POST /newOrder ---------------------------->|
| { identifiers: [                                   |
|     {"type": "dns", "value": "example.com"},       |
|     {"type": "spki", "value": "<base64url(SPKI)>"} |
|   ] }                                              |
| // Server MUST cache raw payload bytes             |
|                                                    |
|<-- (2) order: pending -----------------------------|
|    authorizations = [authz/dns, authz/spki]        |
|                                                    |
|--- POST-as-GET /authz/spki ----------------------->|
|<-- pop-01 challenge: token plus                    |
|    popNonce (sig) or challenge_ciphertext (KEM)    |
|                                                    |
|--- (3a) complete dns-01 -------------------------->|
|<-- updated dns-01 (valid) -------------------------|
|                                                    |
|--- (3b) POST pop-01 challenge URL ---------------->|
|    payload = {                                     |
|      "proof": "...",                               |
|      "newOrderHash": "<sha256(raw_newOrder)>"      |
|    }                                               |
| // Server computes hash on cached bytes,           |
| // Verify proof signature&hash.                    |
|                                                    |
|<-- updated pop-01 challenge (valid) ---------------|
|                                                    |
|--- (4) POST-as-GET /order/xyz -------------------->|
| // If (ALL authzs == valid AND popVerified)        |
| // IF Autofinalize = true: state = processing      |
| // ELSE: state = ready                             |
|<-- order state response ---------------------------|
|                                                    |
+------------------[ CLIENT LOGIC ]------------------+
| if (order.status == "ready") {                     |
                                                // Legacy Clients
|    |--- (5a) POST /order/xyz/finalize {} --------->|
|    |<--  order: processing ------------------------|
| } else {                                           |
                                                // Autofinalize
|  // (5b) order.status is "processing" or "valid")  |
                                                // Client skips
| }                                                  |
|                                                    |
|--- (6) POST-as-GET /order/xyz (poll) ------------->|
|<-- order: valid; certificate URL ------------------|
|                                                    |
|--- (7) POST-as-GET /cert/xyz --------------------->|
|<-- certificate chain ------------------------------|
~~~
{: #fig-pk-1 title="High-level overview of the pop-01 protocol interaction"}

## Design Philosophy: The `spki` Identifier {#design-philosophy-the-spki-identifier}

The `spki` identifier brings the public key into the order's set of identifiers, rather than placing it in a separate field. This yields three properties:

1. **Independent Verification:** Proving possession of a private key is logically independent of proving control over an identifier. The `spki` authorization treats PoP as a verification object in its own right.

2. **Key Fixed at Order Creation:** The key is fixed at the time the order is created. There is no field to echo back, and no channel for another key to enter at finalize.

3. **Order-Specific Binding:** The authorization is specific to a single order. It is not reused across orders (Section 4.3), so the proof is always bound to the order it targets.

## Updates to {{!RFC8555}} {#updates-to}

This document updates {{!RFC8555}} in the following respects:

1. **Finalize Payload (Section 6.1)**: Allows an empty JSON object (`{}`) as the finalize payload when the order contains an accepted `spki` identifier, enabling CSR-less issuance.

2. **Authorization Reuse (Section 4.3)**: Defines a new `spki` authorization type that MUST NOT be reused across orders.

3. **Finalize on Processing Orders (Section 6.2)**: If a server performs autofinalize, a finalize request received while the order is `processing` returns the current order object instead of an `orderNotReady` error.

4. **Identifier Semantics (Sections 3.1, 4.1)**: Introduces the `spki` identifier type, which is a protocol-level marker rather than a certificate identifier.

# Conventions and Definitions {#conventions-and-definitions}

The key words "**MUST**", "**MUST NOT**", "**REQUIRED**", "**SHALL**", "**SHALL NOT**", "**SHOULD**", "**SHOULD NOT**", "**RECOMMENDED**", "**NOT RECOMMENDED**", "**MAY**", and "**OPTIONAL**" in this document are to be interpreted as described in BCP 14 {{!RFC2119}} {{!RFC8174}}.

- **`spki` identifier**: An identifier type representing the public key to be certified. Its value is the Base64URL encoding (without padding) of the canonical DER-encoded SPKI. It requests a dedicated proof-of-possession authorization and MUST NOT be encoded in the issued certificate.
- **Canonical SPKI**: A DER-encoded SubjectPublicKeyInfo conforming to the constraints in Section 3.2.
- **`spki` authorization**: An ACME Authorization object whose identifier type is `spki`. It contains the `pop-01` challenge.
- **`pop-01` challenge**: A challenge type that proves possession of the private key corresponding to the public key declared in the `spki` identifier.
- **`raw_newOrder`**: The exact octet sequence obtained by Base64URL-decoding the JWS `payload` member of the "newOrder" request, before JSON parsing.
- **`newOrderHash`**: The Base64URL encoding of SHA-256 {{!RFC6234}} of `raw_newOrder`. This encoded value MUST decode to exactly 32 octets.

# Declaring the Public Key: The `spki` Identifier {#declaring-the-public-key-the-spki-identifier}

## The `spki` Identifier in `newOrder` {#the-spki-identifier-in-neworder}

A client wishing to use the CSR-less flow declares the public key by including exactly one `spki` identifier in the `identifiers` array of the "newOrder" request, along with at least one certificate identifier:

~~~
{
  "identifiers": [
    { "type": "dns", "value": "example.com" },
    { "type": "spki", "value": "<base64url(canonical SPKI)>" }
  ]
}
~~~

The payload is carried in an account-key-authenticated JWS {{RFC7515}} with media type `application/jose+json`.

The `spki` value is the Base64URL encoding of the DER SubjectPublicKeyInfo defined in {{!RFC5280}}, Section 4.1.2.7, normalized according to Section 3.2. The value is not a query handle, a hash, or an opaque reference: it is the key itself.

The client MUST NOT use `spki` in a `newAuthz` request. This document does not define issuance for an order whose only identifier is `spki`.

## Canonical SPKI Encoding {#canonical-spki-encoding}

Because identifier values are compared byte-for-byte, the encoding for a given key must be unique. The following rules define the canonical form, which the server MUST enforce on input:

*   The value is DER as specified in {{X.690}}, using definite-length encoding, with no trailing octets after the SubjectPublicKeyInfo structure.
*   The AlgorithmIdentifier carries the parameters required by its algorithm specification and omits those it does not require. For EC keys, `parameters` carries the named curve as an OBJECT IDENTIFIER {{!RFC5480}}; for Ed25519, `parameters` is absent {{!RFC8410}}; for ML-DSA and SLH-DSA, `parameters` is absent {{!RFC9881}} {{!RFC9909}}; for ML-KEM, `parameters` is absent {{!RFC9935}}; for rsaEncryption, `parameters` is NULL {{!RFC3279}}.
*   EC public key points use the uncompressed form with a 0x04 prefix {{!RFC5480}}. Compressed points are not canonical.
*   RSA public keys use minimal encoding for the modulus and public exponent, with no extra leading 0x00 octets except the single 0x00 required to keep the INTEGER positive {{X.690}}.
*   ML-KEM public keys carry the raw encapsulation key octets in the subjectPublicKey BIT STRING, without extra ASN.1 wrapping, with a length matching the declared parameter set {{!RFC9935}}.
*   No whitespace, padding, or non-Base64URL characters appear in the identifier value.

The server MUST reject a request with `urn:ietf:params:acme:error:badSpki` if it receives a decodable but non-canonical value.

## Server Processing of `spki` {#server-processing-of-spki}

A server implementing this specification MUST reject the request with `urn:ietf:params:acme:error:malformed` if it contains more than one `spki` identifier, the `spki` value is not a syntactically valid Base64URL string, or the order contains no certificate identifier.

For requests it accepts, the server:

- MUST decode the value and verify it is a canonical SubjectPublicKeyInfo per Section 3.2.
- MUST verify that the AlgorithmIdentifier, algorithm-specific public key encoding and length, and key parameters are supported for proof-of-possession. For ML-KEM keys, the server MUST apply the encapsulation-key type check and modulus check specified in {{FIPS-203}}, Section 7.2.
- MUST verify that the declared key differs from the account public key. Equality is determined by a byte comparison of the canonical DER SPKI.
- MUST atomically store the accepted identifier value and `newOrderHash` as order data.
- MUST create exactly one authorization for the `spki` identifier and MUST place its URL in the order's `authorizations` array.
- MUST create at least one `pop-01` challenge in that authorization.
- MUST NOT attach a `pop-01` challenge to any certificate identifier authorization.
- MUST verify that the parsed order is consistent with the `raw_newOrder`. If the payload contains duplicate JSON keys, the server MUST reject the request with `malformed`.

## Authorization Creation and Matching {#authorization-creation-and-matching}

For orders carrying an `spki` identifier, the client MUST use the standard ACME mechanism defined in {{!RFC8555}}, Section 7.1.3, to locate the corresponding authorization: it retrieves each authorization URL and matches the `identifier` object by exact byte equality of its `type` and `value` strings. Clients MUST NOT infer the `spki` authorization based on array position, and servers MAY return authorizations in any order.

The authorization with an `spki` identifier MUST contain at least one `pop-01` challenge. It MUST NOT contain any other challenge type defined for certificate identifier validation (e.g., `dns-01`, `http-01`), because those challenge types are for a different verification purpose. The authorization MAY carry multiple `pop-01` challenges or other future PoP challenge types.

## Server Capability Advertisement {#server-capability-advertisement}

An ACME server can advertise support for this extension in its Directory metadata:

~~~
{
  "newNonce": "https://acme.example.com/acme/new-nonce",
  "newAccount": "https://acme.example.com/acme/new-acct",
  "newOrder": "https://acme.example.com/acme/new-order",
  "meta": {
    "popSupported": true,
    "popStarSupported": true,
    "popAutofinalizeSupported": true
  }
}
~~~

| Field | Type | Meaning |
| :--- | :--- | :--- |
| `popSupported` | boolean | The server accepts the `spki` identifier type and `pop-01` challenge, and supports CSR-less finalize. |
| `popStarSupported` | boolean | The server accepts the `spki` identifier in STAR orders and uses the verified key for auto-renewals. |
| `popAutofinalizeSupported` | boolean | The server MAY transition an order from `ready` to `processing` without a finalize request (Section 6.2). |

The absence or a false value of a field indicates the client cannot rely on that capability. A server that does not implement this specification will reject the request with `unsupportedIdentifier`.

## Composition with Other ACME Extensions {#composition-with-other-acme-extensions}

The following rules apply to CSR-less orders carrying other extensions:

- **Certificate Profiles:** An `spki` identifier and a `profile` MAY appear in the same `newOrder` request.
- **STAR Certificates:** An `spki` identifier and an `auto-renewal` object MAY appear in the same request. The key recorded at bootstrap serves as the persistent public key for all auto-renewals. The client MUST NOT change the key during the auto-renewal period. The client SHOULD check the `popStarSupported` field before initiating a STAR order. For renewals, the server MUST reuse the bootstrap proof only while the order is active and the `spki` authorization remains valid and unexpired.
- **Device Attestation:** The `spki` authorization and device attestation authorization are independent and both MUST be `valid` before the order becomes `ready`. For key attestation, the server MUST verify that the attestation binds the device identifier in the order to the public key in the accepted `spki` identifier ({{I-D.ietf-acme-device-attest}}).

# The `pop-01` Challenge {#the-pop-01-challenge}

## The `spki` Authorization {#the-spki-authorization}

A server accepting an `spki` identifier creates exactly one authorization for it:

~~~
{
  "identifier": {
    "type": "spki",
    "value": "<base64url(canonical SPKI)>"
  },
  "status": "pending",
  "challenges": [
    {
      "type": "pop-01",
      "url": "https://acme.example.com/acme/chall/abc123",
      "status": "pending",
      "token": "<base64url random value>",
      "popNonce": "<base64url(32 random octets)>"
    }
  ]
}
~~~

The authorization carries the key in its `identifier`; the challenge does not repeat it. All validation paths obtain the key from the authorization containing the challenge, following the challenge-to-authorization relationship defined in {{!RFC8555}}, Section 7.5.1.

## Challenge Object Fields {#challenge-object-fields}

The fields of a `pop-01` challenge depend on whether the key is a signature key or a KEM key.

**Signature key:**

~~~
{
  "type": "pop-01",
  "url": "https://acme.example.com/acme/chall/abc123",
  "status": "pending",
  "token": "<base64url random value>",
  "popNonce": "<base64url(32 random octets)>"
}
~~~

**KEM key:**

~~~
{
  "type": "pop-01",
  "url": "https://acme.example.com/acme/chall/def456",
  "status": "pending",
  "token": "<base64url random value>",
  "challenge_ciphertext": "<base64url(ML-KEM ciphertext)>"
}
~~~

- `token`: A random value identifying the challenge, containing at least 128 bits of entropy {{RFC4086}}.
- **`popNonce`** (signature keys only): A server-generated random value. Before Base64URL encoding, it MUST be exactly 32 octets (256 bits) of random data, giving the concatenation in Section 5.1 a fixed-length field.
- **`challenge_ciphertext`** (KEM keys only): The Base64URL encoding of the ciphertext resulting from encapsulating to the key in the authorization identifier.

`popNonce` and `challenge_ciphertext` are mutually exclusive; each `pop-01` challenge object MUST contain exactly one of them. The challenge object does not contain a `key` field: the key is the `identifier` value of the authorization containing it.

## Authorization Reuse and Lifecycle {#authorization-reuse-and-lifecycle}

The `spki` authorization MAY carry multiple challenges. At least one `pop-01` challenge is required, and extensions may define other challenge types. Within an authorization, challenges are alternatives.

The authorization reuse scenarios of {{!RFC8555}}, Section 7.1.3, do not apply to `spki` authorizations. Such an authorization:

- MUST NOT be reused from another order.
- MUST NOT be obtained via pre-authorization.
- MUST NOT be satisfied by an external authorization.
- Requires a new authorization and new challenge material for each order carrying the same `spki` identifier.

The `spki` authorization is a normal ACME authorization and follows the {{!RFC8555}} state machine, including `invalid`, `deactivated`, `expired`, and `revoked` terminal states. A client MAY deactivate it via a standard deactivation request; the server MUST accept this request like any other authorization and MUST NOT treat deactivation as a proof failure.

# Proof-of-Possession Execution {#proof-of-possession-execution}

## PoP for Signature Keys {#pop-for-signature-keys}

In signature mode, the challenge carries a `popNonce`. The client constructs the proof as follows:

1. Let `raw_newOrder` be the octets obtained by Base64URL-decoding the `newOrder` JWS payload before JSON parsing.

2. Compute `newOrder_hash = SHA-256(raw_newOrder)` and encode it as `newOrderHash` in the response (Section 5.3).

3. Let `popNonce_octets` be the octets obtained by decoding the `popNonce` field.

4. Construct the message to be signed:

   ~~~
   to_sign = "ACME-pop-01-sig v1:" || popNonce_octets
                || newOrder_hash
   ~~~

   where `||` denotes octet concatenation, and "ACME-pop-01-sig v1:" is a fixed 19-octet ASCII domain separation prefix. The `newOrder_hash` occupies the final 32 octets.

5. Compute the proof:

   ~~~
   proof = base64url( Sign(privateKey, to_sign) )
   ~~~

The signature algorithm is determined by the key type declared in the authorization identifier. The following table defines the normative baseline proof mappings:

| Key type | SPKI AlgorithmIdentifier | Signature algorithm |
| :--- | :--- | :--- |
| EC P-256 | id-ecPublicKey, namedCurve = secp256r1 | ECDSA with SHA-256 |
| EC P-384 | id-ecPublicKey, namedCurve = secp384r1 | ECDSA with SHA-384 |
| EC P-521 | id-ecPublicKey, namedCurve = secp521r1 | ECDSA with SHA-512 |
| Ed25519 | 1.3.101.112 | Ed25519 {{!RFC8032}} |
| RSA | rsaEncryption (1.2.840.113549.1.1.1) | RSASSA-PSS with SHA-256 |
| ML-DSA-44 | 2.16.840.1.101.3.4.3.17 | ML-DSA-44 {{FIPS-204}} |
| ML-DSA-65 | 2.16.840.1.101.3.4.3.18 | ML-DSA-65 {{FIPS-204}} |
| ML-DSA-87 | 2.16.840.1.101.3.4.3.19 | ML-DSA-87 {{FIPS-204}} |
| SLH-DSA-SHA2-128s | 2.16.840.1.101.3.4.3.20 | SLH-DSA-SHA2-128s{{FIPS-205}} |
| SLH-DSA-SHA2-128f | 2.16.840.1.101.3.4.3.21 | SLH-DSA-SHA2-128f{{FIPS-205}} |
| SLH-DSA-SHA2-192s | 2.16.840.1.101.3.4.3.22 | SLH-DSA-SHA2-192s{{FIPS-205}} |
| SLH-DSA-SHA2-192f | 2.16.840.1.101.3.4.3.23 | SLH-DSA-SHA2-192f{{FIPS-205}} |
| SLH-DSA-SHA2-256s | 2.16.840.1.101.3.4.3.24 | SLH-DSA-SHA2-256s{{FIPS-205}} |
| SLH-DSA-SHA2-256f | 2.16.840.1.101.3.4.3.25 | SLH-DSA-SHA2-256f{{FIPS-205}} |
{: #tab-1 title="Signature-Key Proof Algorithm Mappings"}

A client using a listed key type MUST use the corresponding mapping, and a server that accepts that key type MUST verify the proof accordingly.

ECDSA proofs MUST use the {{P1363}} encoding `r || s`, with each unsigned integer encoded in big-endian order in exactly 32, 48, or 66 octets for P-256, P-384, or P-521, respectively. RSA proofs MUST use PS256 ({{RFC7518}}, Section 3.5), including MGF1 with SHA-256 and a 32-octet salt. ML-DSA and SLH-DSA proofs MUST use the pure signature algorithm with an empty context.

## PoP for KEM Keys {#pop-for-kem-keys}

In KEM mode, the challenge carries `challenge_ciphertext`. The KEM algorithm is determined by the `AlgorithmIdentifier` in the authorization identifier: the OID selects the parameter set, its `parameters` field is absent {{!RFC9935}}, and the `subjectPublicKey` BIT STRING contains exactly the raw encapsulation key octets without extra ASN.1 wrapping, with a length matching the parameter set in {{tab-2}}.

| Key type | Public key length (octets) | Ciphertext length (octets) | SPKI AlgorithmIdentifier OID |
| :--- | :--- | :--- | :--- |
| ML-KEM-512 | 800 | 768 | 2.16.840.1.101.3.4.4.1 |
| ML-KEM-768 | 1184 | 1088 | 2.16.840.1.101.3.4.4.2 |
| ML-KEM-1024 | 1568 | 1568 | 2.16.840.1.101.3.4.4.3 |
{: #tab-2 title="ML-KEM Parameter Mappings"}

**Composite KEM keys.** The construction in this section is algorithm-agnostic: it only requires that both parties can encapsulate, decapsulate, and agree on a secret. When {{I-D.ietf-lamps-pq-composite-kem}} is published, composite keys are supported solely via their AlgorithmIdentifier: they use the encoding and AlgorithmIdentifier defined in that document, the flow below applies as-is, and the length checks in Section 3.3 and this section evaluate against the composite lengths defined there. The composite KEM is treated here as a single KEM entity; its internal ECDH, X25519, or X448 components are not exposed to the protocol.

On the server side, when creating the authorization and its challenge:

1. After the checks in Section 3.3 pass, run Encaps against the key in the authorization identifier to obtain a secret `shared_secret` and a ciphertext `ct`.

2. Verify that the `ct` length exactly matches the declared parameter set. If not, fail with `serverInternal`.

3. Derive the MAC key using HKDF {{!RFC5869}}:

   ~~~
   prk = HKDF-Extract[SHA-256](salt, IKM = shared_secret)
   mac_key = HKDF-Expand[SHA-256](prk,
             info = ASCII("ACME-pop-01-KEM v1"), L = 32)
   ~~~

   For HKDF-Extract, the salt is omitted; implementations MUST use the default value from {{!RFC5869}}, Section 2.2, which is a string of HashLen zero octets.

4. Each invocation produces a new ephemeral secret and ciphertext. The server MUST NOT reuse a ciphertext across challenges. The fresh encapsulation makes the `mac_key` unique to this challenge, preventing replay against another challenge even for identical order payloads. The order hash also prevents reuse of the proof for a different order payload (Section 5.5).

5. Place the Base64URL encoding of `ct` into `challenge_ciphertext`, and store `mac_key` as challenge state bound to the order.

6. Once the challenge object is constructed, atomically commit the order, authorization, challenge, and proof state. After success, destroy `shared_secret`, `prk`, and all intermediate secrets except the retained `mac_key`.

On the client side, when generating the proof:

1. Let `ct` be the octets obtained by decoding `challenge_ciphertext`.

2. Run Decaps with the private key corresponding to the authorization identifier to obtain `shared_secret`.

3. Derive `mac_key` using the same parameters as the server, omitting the salt and using the default value from {{!RFC5869}}, Section 2.2.

4. Compute `newOrder_hash = SHA-256(raw_newOrder)`, and encode it as `newOrderHash`.

5. Compute the proof:

   ~~~
   proof = base64url( HMAC-SHA-256(mac_key, newOrder_hash) )
   ~~~

The client SHOULD verify that the length of the decoded challenge_ciphertext matches the expected length for the KEM algorithm identified by the authorization identifier, to reject malformed ciphertexts early and avoid unexpected behavior in decapsulation.

The client MUST NOT use shared_secret directly as the HMAC key; mac_key MUST be derived via HKDF.  After submitting the proof, the client SHOULD immediately destroy shared_secret, prk, and mac_key from memory.

## Client Response Submission {#client-response-submission}

The client submits the proof to the challenge URL using an ACME JWS authenticated with the account key. The decoded payload contains two members:

~~~
{
  "proof": "<base64url(proof_bytes)>",
  "newOrderHash": "<base64url(sha256(raw_newOrder))>"
}
~~~

- `proof`: The signature (signature mode) or HMAC (KEM mode), Base64URL-encoded.
- `newOrderHash`: The Base64URL encoding of SHA-256(`raw_newOrder`).

`newOrderHash` is REQUIRED in both modes. It gives the server a value to compare with its cached octets and gives the signing device a digest of the order contents. A proof missing this member MUST be rejected.

The server MUST ignore any other members in the response payload. The server MUST reject the request with `urn:ietf:params:acme:error:malformed` if the payload is not a valid JSON object, `proof` or `newOrderHash` is missing or non-string, Base64URL is invalid, or `newOrderHash` does not decode to exactly 32 octets.

## Server Validation {#server-validation}

This section describes how the server validates the submitted proof and manages the lifetime of proof material.

### Validation Steps {#validation-steps}

Upon receiving a syntactically valid response, the server:

1. Retrieves the key from the authorization identifier, the stored `newOrderHash`, and the challenge-specific material (`popNonce` octets or `mac_key`).

2. MUST atomically move the challenge from `pending` to `processing` only while the authorization and order are `pending` and the material is unconsumed. A duplicate submission MUST NOT start a second validation.

3. Compares the submitted `newOrderHash` with the stored value in constant time, before any signature operation. If they differ, the server fails the validation as described in step 5.

4. Verifies the proof:

   - Signature mode: Constructs `to_sign` from the stored `popNonce` octets and the stored `newOrder_hash`, and verifies the signature.
   - KEM mode: Computes `HMAC-SHA-256(mac_key, newOrder_hash)` and compares it in constant time.
5. The server MUST commit the result atomically only while the challenge is `processing`, the authorization and order are `pending`, and the proof material is unconsumed. Otherwise it discards the result. On success, it sets the challenge and the containing `spki` authorization to `valid`. On failure, it sets both to `invalid`, records `urn:ietf:params:acme:error:badPoP` on the challenge, and sets the order to `invalid`.

6. After updating resource states, applies the lifecycle rules defined in Section 5.4.2.

The server MAY perform synchronous validation, in which case `processing` may be transient and unobservable.

### Proof-Material Lifecycle {#proof-material-lifecycle}

The server MUST destroy the stored `popNonce` octets (signature mode) or `mac_key` (KEM mode) and mark the material as consumed upon the earliest of the following events:

*   The associated STAR order {{!RFC8739}} enters `canceled`.
*   The `pop-01` challenge enters `valid` or `invalid`.
*   Another challenge satisfies the containing authorization. The server MUST retire the other `pending` or `processing` challenges and discard their late results.
*   The containing `spki` authorization enters `invalid`, `deactivated`, `expired`, or `revoked`.
*   The associated order enters `invalid`, including expiration of an unfinalized order or another authorization entering a terminal state other than `valid`.
*   The ACME account owning the order enters `deactivated` or `revoked`.

If the containing authorization enters a terminal state while the challenge is still `pending` or `processing`, the server MUST set the challenge to `invalid` without replacing the authorization's own terminal state. If the associated order enters `invalid`, the server MUST set `pending` or `processing` challenges to `invalid` and MUST set the containing authorization to `invalid` if it is still `pending`.

After any of the above triggers, the server MUST NOT process another proof submission or change the challenge state in response to one. Account-authenticated POST-as-GET retrieval of terminal challenges remains subject to {{!RFC8555}}. Destruction triggered by account deactivation or revocation does not itself define further order, authorization, or challenge state transitions; those transitions are handled per {{!RFC8555}}, Section 7.3.6, and server policy.

## Order Binding {#order-binding}

Both the signature-mode `to_sign` and the KEM-mode HMAC input include SHA-256(raw_newOrder). This binds the proof to the exact decoded JWS payload octets of the "newOrder" request. Any change to those octets causes proof verification to fail.

Implementations MUST NOT hash a re-serialized JSON object.

The proof binds only to the JWS payload, not the protected header. The integrity of the protected header (algorithm, account identifier, nonce) is already guaranteed by the outer account-key JWS signature. Binding the certificate-key proof to the payload alone ensures the proof attests to the content of the order itself, independent of the account authentication layer.

**Proof construction versioning.** Both proof constructions carry a version marker in their domain separation prefixes ("v1"): `"ACME-pop-01-sig v1:"` for signature keys and `"ACME-pop-01-KEM v1"` for KEM keys. The trailing colon in the signature-mode prefix is part of the domain separation string; it is absent in KEM mode, where the string serves as the HKDF `info` and needs no delimiter. The marker is a domain separation label, not an in-band negotiation mechanism; any incompatible change to a construction requires a new challenge type in a separate extension specification.

# Finalization {#finalization}

## Finalize Request {#finalize-request}

For orders carrying an accepted `spki` identifier, once the order enters `ready`, the client sends an account-key-authenticated finalize JWS whose payload is a JSON object with no members:

~~~
{}
~~~

The value `e30` is the Base64URL encoding of the two UTF-8 octets `{}`. This is the deterministic representation the client SHOULD use.

Only when transitioning a `ready` order to `processing`, the server MUST verify that every authorization of the order (including the `spki` authorization) is still valid and unexpired. If any authorization is in a terminal state other than `valid`, the server MUST set the order to `invalid` and return the corresponding error. Concurrent finalize and autofinalize attempts MUST start issuance at most once.

For orders carrying an accepted `spki` identifier, the server MUST reject any finalize payload that is not an empty JSON object, including payloads containing a `csr` member, with `urn:ietf:params:acme:error:malformed`. This requirement applies only to the finalize endpoint; other authenticated POSTs to the order resource (such as STAR cancellation per {{!RFC8739}}, Section 3.1.2) are unaffected.

If the order is still `pending` (e.g., the `spki` authorization is not yet valid), the server MUST return `orderNotReady`, consistent with {{!RFC8555}}, Section 7.4. If the order is already `processing` (e.g., as a result of autofinalize per Section 6.2), the server MUST process it as described in that section, returning the current order object rather than an `orderNotReady` error. If the order is already `valid`, the server MUST return the current order object unchanged.

## Autofinalize {#autofinalize}

A server advertising `popAutofinalizeSupported: true` MAY transition an order carrying an accepted `spki` identifier from `ready` directly to `processing` after all authorizations are valid, without waiting for a finalize request.

A server performing autofinalize:

- MUST have everything required to construct the certificate at the time of transition.
- MUST perform the same authorization re-check required for a finalize request.
- MUST accept a finalize request while the order is `processing` and respond with the current order object rather than `orderNotReady`, preventing clients written to a "finalize after ready" sequence from failing due to an unobservable race.
- MUST NOT revert an order from `processing` or `valid` to `ready`.

**Backward Compatibility Fallback:**
Clients MUST NOT assume the order will remain in `ready`. A client polls the order URL and proceeds when the status is `processing` or `valid`, and sends a finalize request only when it observes `ready`. If a client sends a finalize request after the order has transitioned to `processing`, it MUST treat the returned order object as authoritative.

## Certificate Issuance {#certificate-issuance}

In response to a successful finalize request, the server returns HTTP 200 with the updated order object, as specified in {{!RFC8555}}. When issuing the certificate, the server uses the following parameters:

**Public Key:** The key contained in the accepted `spki` identifier. The server MUST confirm that the key placed in the certificate is exactly the one that was verified.

* For DER X.509 certificates, this is determined by a byte-for-byte comparison of the `SubjectPublicKeyInfo` octets.
* For C509 certificates {{I-D.ietf-cose-cbor-encoded-cert}}, the server MUST verify that the CBOR-encoded `subjectPublicKey` represents the same key as the canonical DER SPKI in the identifier. Implementations SHOULD decode the parameters from both encodings and compare the underlying values (e.g., RSA modulus and exponent, EC curve and point, ML-KEM parameter set and key octets). Support for C509 is optional; implementations that do not support it are unaffected.

**Identifiers:** The certificate identifiers authorized for this order. The `spki` identifier MUST NOT be encoded anywhere in the certificate, including its `subject` and `subjectAltName` extensions.

**Other Fields and Extensions:** All remaining fields and extensions (e.g., subject, validity, key usage, extended key usage) are determined by CA policy and the certificate profile selected in the order, if any. This document does not specify their values. When a profile is used, the profile determines the construction of the rest of the certificate. Clients that previously conveyed extensions via the CSR `extensionRequest` attribute can express those extensions through a profile; this document does not define a mechanism for arbitrary client-supplied extensions.

# Security Considerations {#security-considerations}

## Security Model and Threat Analysis {#security-model-and-threat-analysis}

The `pop-01` challenge proves that the entity participating in this ACME transaction held the private key corresponding to the public key in the `spki` identifier at the moment the challenge completed. It does not prove control over any certificate identifier. Identifier control and key possession are independent authorizations; an order becomes `ready` only when both are valid.

{{tab-3}} summarizes the security guarantees under this threat model.

| Attacker capability | Security guarantee |
| :--- | :--- |
| Controls the identifier, but does not hold the certificate private key | Cannot make the `spki` authorization valid; cannot obtain a certificate. |
| Holds the certificate private key, but does not control the identifier | Cannot satisfy certificate identifier authorizations; cannot obtain a certificate. |
| Can tamper with the finalize traffic | Cannot substitute the key; the key was fixed when the order was created. |
| Can read all protocol traffic | Cannot forge a proof; cannot obtain KEM shared secrets. |
| Can induce a victim's signing device to sign a proof | Submission is authenticated by the account that created the order, preventing cross-account submission; the proof covers the order contents; a mismatch between the device-signed hash and the server's recorded order is detected. |
{: #tab-3 title="Threat Model and Security Guarantees"}

**Elimination of Late Binding.** In the CSR flow, the public key arrives at the finalize stage after all authorizations are complete. An order can become `ready` based on identifier validation while the key is still undetermined, meaning a party capable of influencing the finalize request could, in principle, substitute a different key. In this design, the key is part of the order's identifiers; there is no subsequent channel for another key to enter. This is not a flaw in {{!RFC8555}}: under its threat model, where the account key is uncompromised and the client environment is trusted, CSR substitution is not a protocol-layer attack. The value here is that the order, at the moment it becomes `ready`, is the complete specification of the certificate.

**Transient Proof.** The challenge proves possession at the moment of completion, not throughout the certificate's lifetime. This is consistent with CSR-based issuance, where the self-signature is likewise evidence at submission time. Deployments requiring continuous assurance should use short-lived certificates or other operational means.

## Proxy MITM and Blind Signing {#proxy-mitm-and-blind-signing}

Deployments may place a proxy between the client and the server, or between the client and a signing device (e.g., a hardware token or secure element). The proxy holds the account key and assembles the `newOrder` request; the device holds the certificate private key and generates the proof.

A malicious proxy could attempt a **cross-order substitution attack**. Fresh challenge material prevents replay of an earlier proof, but the proxy can still request a fresh proof. The proxy creates a new order with its account, places the identifier it wishes to bind to the victim's key, and forwards that order's challenge to the device disguised as a renewal requested by the owner. Without order binding, the device proves possession without checking the order, and the server issues a certificate binding the unintended identifier to the victim's key.

**Eliminating the CSR Swap Window**: In the traditional CSR flow, a malicious proxy that holds the account key could submit a different CSR after authorizations are complete. By moving the PoP proof into the order via the `spki` authorization, this document eliminates the window where a proxy could swap out the CSR at finalization. Because the certificate key is declared at order creation and proven before issuance, there is no CSR left to swap.

`newOrderHash` mitigates the blind-signing risk when the device or a component trusted by the key holder checks the order contents and hashes the same `raw_newOrder` octets. A signing device with a display SHOULD display the identifiers and public key covered by the order hash and SHOULD reject signing if they do not match the owner's request. A device that accepts only a digest from the proxy cannot detect the substitution.

## Cryptographic Binding {#cryptographic-binding}

Because the public key is declared as the `spki` identifier, the binding between the key and the authorization is structural rather than achieved through a separate cross-referencing field. The authorization inherently names the key it verifies.

The proof input additionally includes `SHA-256(raw_newOrder)`. This cryptographically binds the Proof-of-Possession (PoP) to the exact order context, covering the `spki` identifier, all certificate identifiers, and every other field as encoded by the client. The server maintains this binding through the authenticated challenge-to-authorization-to-order-to-account relationship.

Two orders with identical payload octets have the same `newOrderHash`. Fresh challenge material (`popNonce` or the key derived from a fresh KEM encapsulation) and its association with the order distinguish their proofs.

## Nonce and KEM Key Management {#nonce-and-kem-key-management}

`popNonce` MUST be exactly 32 octets (256 bits of entropy) and MUST NOT be reused across challenges, giving the concatenation in Section 5.1 fixed-length boundaries. The server marks signature-mode material as consumed and handles subsequent submissions per Section 5.4.1.

In KEM mode, both parties MUST use the HKDF-SHA-256 parameters specified in Section 5.2 and MUST NOT use the `shared_secret` directly as an HMAC key. The server MUST compare the submitted proof in constant time.

**Server-side `mac_key` compromise.** The server holds only the derived `mac_key`, and only for the lifetime of the challenge. If this value is compromised, an attacker could construct a valid proof for that challenge and obtain issuance for the order. Challenge uniqueness limits the damage to a single challenge, and destruction at termination limits the time window. Servers SHOULD protect the in-memory `mac_key` with the same means used to protect other authentication material, and high-value deployments SHOULD consider hardware-backed protection. In STAR orders, the risk is confined to the bootstrap phase, since renewals do not retain `mac_key`.

## Algorithm and Key Rejection {#algorithm-and-key-rejection}

A server MUST reject keys it cannot parse, or for which it has not implemented the applicable mapping in Section 5.1 or 5.2, using `urn:ietf:params:acme:error:badSpki`. A server MAY reject syntactically valid keys based on CA policy. Both rejections use `urn:ietf:params:acme:error:badSpki`.

Rejections for reasons unrelated to the key itself (e.g., the account is not authorized for CSR-less issuance) use `urn:ietf:params:acme:error:spkiRejectedByPolicy`. The distinction is intentional: `badSpki` targets the key value (syntax, algorithm, parameters, or being identical to the account key), whereas `spkiRejectedByPolicy` targets a key that is acceptable but not permitted.

**Algorithm identifier stability.** For an accepted order, the identifier value and the key used for verification are the same octets, and processing follows the algorithm in the decoded SPKI. A DER X.509 certificate carries the identical SPKI octets; for other encodings, equivalence is determined per Section 6.3. The mapping in Section 5.1 is not an ACME-wide allowlist; adding a new mapping requires an extension specification.

## Revocation of KEM-Bound Certificates {#revocation-of-kem-bound-certificates}

{{!RFC8555}}, Section 7.6 defines two methods for authenticating revocation: the ACME account key, and the certificate private key. For KEM-bound certificates, the second is unavailable because the key cannot sign.

For ordinary certificates, the server MUST accept revocation by the issuing account or by an account holding authorizations for every identifier in the certificate ({{!RFC8555}}, Section 7.6).

Combining KEM keys with STAR {{!RFC8739}} concentrates control in the account key: STAR certificates cannot be explicitly revoked, a `revokeCert` request is rejected with `autoRenewalRevocationNotSupported` ({{!RFC8739}}, Sections 3.1.2 and 6.1), and the KEM key cannot use the certificate-key path. Canceling the `valid` STAR order via the account key is the only in-protocol means to stop issuance after a key compromise. Such deployments MUST prioritize the protection and backup of the account key, and SHOULD favor shorter STAR lifetimes to limit exposure. Account key loss can leave renewals continuing until the `end-date`.

## Relationship to Established PoP Security {#relationship-to-established-pop-security}

**For signature keys**, the proof is a digital signature over challenge material. It offers the same guarantees as a CSR self-signature: only the holder of the private key can generate it, and it can be verified by any third party.

**For KEM keys**, the proof is a MAC over the order digest using a key derived from the decapsulated secret. It demonstrates to the server that the client can decapsulate. It does not provide non-repudiation: the encapsulation is initiated by the server, and the server itself can compute the expected MAC. A client therefore cannot present this proof to a third party as evidence of key possession.

In the ACME context, this does not weaken security. The server is the relying party, and its concern is to confirm that the requester holds the key before issuance. A client that cannot decapsulate cannot produce the MAC, and the proof is bound to the order hash and a fresh ciphertext. Deployments requiring externally verifiable proof of possession (e.g., audited public trust CAs) SHOULD prefer certificate keys capable of signing, or await a future extension for KEM signature proofs. Where a signing key is not feasible, a CA SHOULD assess whether logging the exchange (ciphertext, submitted proof, timestamp) satisfies its internal audit requirements, recognizing that such logs cannot be verified by third parties.

## Privacy Considerations {#privacy-considerations}

The `spki` identifier carries the public key. Reusing the same value across multiple orders makes those transactions correlatable. Where key continuity is not required, using a new key per order reduces correlation and is preferable.

Key reuse remains valid. Renewal, pinning, escrow, and pre-provisioned hardware keys may require the same key across multiple certificates. Each reuse still requires a new authorization, new challenge material, and a new proof, so each issuance is independently verified.

The `spki` identifier is long and structured and appears in order objects, authorization objects, and access logs. Servers SHOULD treat it as a key identifier rather than a name, SHOULD NOT log it at a level retained longer than necessary, and SHOULD retain the key and proof data only as long as required for order processing, issuance, security investigations, and auditing.

# IANA Considerations {#iana-considerations}

## ACME Identifier Types Registry {#acme-identifier-types-registry}

IANA is requested to add the following entry to the "ACME Identifier Types" registry:

| Label | Description | Reference |
| :--- | :--- | :--- |
| `spki` | Auxiliary identifier type carrying the public key to be certified and requesting a dedicated PoP authorization. | This document |
{: #tab-4 title="ACME Identifier Types Registry Entry"}

## ACME Validation Methods Registry {#acme-validation-methods-registry}

IANA is requested to add the following entry to the "ACME Validation Methods" registry:

| Label | Identifier Type | ACME | Reference |
| :--- | :--- | :--- | :--- |
| `pop-01` | `spki` | Y | This document |
{: #tab-5 title="ACME Validation Methods Registry Entry"}

## ACME Directory Metadata Fields Registry {#acme-directory-metadata-fields-registry}

IANA is requested to add the following entries to the "ACME Directory Metadata Fields" registry:

| Field Name | Field Type | Reference |
| :--- | :--- | :--- |
| `popSupported` | boolean | This document |
| `popStarSupported` | boolean | This document |
| `popAutofinalizeSupported` | boolean | This document |
{: #tab-6 title="ACME Directory Metadata Fields Registry Entries"}

## ACME Error Types Registry {#acme-error-types-registry}

IANA is requested to add the following entries to the "ACME Error Types" registry:

| Type | Description | Reference |
| :--- | :--- | :--- |
| `badSpki` | The `spki` value does not conform to the canonical encoding, carries an unsupported algorithm, is identical to the account key, or exceeds server limits. | This document |
| `spkiRejectedByPolicy` | The key is syntactically valid, but CSR-less issuance is not allowed for this account. | This document |
| `badPoP` | The submitted proof-of-possession failed validation. | This document |
{: #tab-7 title="ACME Error Types Registry Entries"}

# Implementation Considerations {#implementation-considerations}

## ACME Server (CA) {#acme-server-ca}

**Obtaining and storing `newOrderHash`.** The server MUST retain the `raw_newOrder` octets, compute `newOrderHash` on them, and parse the request object from the same sequence of octets. It MUST NOT hash a re-serialized object (Section 5.5). It stores this hash with the order and retrieves it through the challenge-to-authorization-to-order relationship during validation.

A server that terminates TLS, or that uses a framework which normalizes whitespace or member ordering when parsing the payload, must capture the decoded payload octets before parsing. An implementation that loses the original octets here cannot validate this extension for any client whose serialization differs.

**Storing and indexing the key.** The server stores the `spki` identifier value with the order. Authorization lookups are answered by the authorization's own `identifier` field, so the value never needs to be reconstructed. Because the value is long (an ML-KEM-1024 key is about 1.6 KB before encoding), implementations SHOULD avoid storing it in structures designed for DNS names and SHOULD avoid logging it at a high verbosity level.

The requirements for receiving, validating, and storing the key are in Section 3.3 and are not repeated here. For signature keys, generate a fresh 32-octet `popNonce` and retain the decoded octets only until Section 5.4.2 applies. For KEM keys, check the ciphertext length after encapsulation, retain only the `mac_key`, and compare proofs in constant time.

**Public key comparison for account key exclusion.** When comparing the declared key with the account public key, the server MUST use the canonical DER SPKI of the account key as the baseline. Implementations should note that the same RSA modulus may carry extra leading zeros, EC points may appear in compressed or uncompressed form while SPKI uses the uncompressed form {{!RFC5480}}, and ML-KEM keys have only one encoding {{!RFC9935}}. Regardless of encoding differences, the server MUST reject keys that are cryptographically identical to the account key, which is what canonicalization makes checkable.

**Rate limiting for KEM encapsulation.** Encapsulation is more expensive than signature verification for classical keys, and an attacker could create orders with KEM keys to consume resources. Servers SHOULD rate-limit `newOrder` requests carrying `spki` identifiers, especially for KEM key types, and SHOULD apply limits per account and per source address. They MAY reject KEM keys beyond a configured resource limit with `badSpki`.

**Error returns.** For a well-formed proof that fails validation, the server returns HTTP 200 with the updated `invalid` challenge carrying the `badPoP` error. Syntactic failures at the request layer return a top-level `malformed` problem response.

## ACME Client {#acme-client}

Before requesting CSR-less issuance, the client can check `popSupported`. For a CSR-less request, the client:

*   Serializes the `newOrder` object once, preserves its octets as `raw_newOrder`, and uses it as the JWS payload.
*   Includes exactly one `spki` identifier carrying the canonical SPKI of its key, plus at least one certificate identifier.
*   Upon receiving the order, locates the `spki` authorization by identifier object rather than position, verifies its identifier value is byte-identical to the one sent, and checks that it contains at least one `pop-01` challenge.
*   Constructs the `proof` and `newOrderHash`, and submits both in an account-key-authenticated challenge JWS.
*   Polls the order URL until the status is `ready`, `processing`, or `valid`, and sends a finalize request only when it observes `ready`. An `invalid` order ends the attempt.

### Fallback Behavior {#fallback-behavior}

The CSR fallback rules below apply only when the client can construct a valid CSR with the requested key. Whenever fallback would be required for a KEM-only key or another key that cannot produce the CSR, the client MUST stop and report that CSR-less issuance is unavailable.

**Preflight.** Before creating an order, the client SHOULD check `popSupported` in the directory metadata. If absent or false, the client MUST use the standard CSR flow.

**Rejection fallback.** If `newOrder` is rejected with `unsupportedIdentifier`, the client MUST abandon the CSR-less attempt and create a new order using the CSR flow.

**Inconsistent response fallback.** If the returned order lacks the `spki` identifier, or has no authorization whose identifier matches the value it sent, the client MUST treat the CSR-less request as rejected and fall back to CSR-based issuance.

**STAR capability fallback.** If the client intends to use a STAR order and the server does not advertise `popStarSupported`, the client MUST NOT include the `spki` identifier in that order and SHOULD fall back to the CSR-based STAR flow.

For example, a client falling back to CSR uses the standard flow with only certificate identifiers:

~~~
{
  "identifiers": [
    { "type": "dns", "value": "example.com" }
  ]
}
~~~

## Implementation Status {#implementation-status}

*Note to the RFC Editor: Please remove this section before publication. This section follows the guidelines in {{?RFC7942}}.*

The following experimental implementations include support for earlier drafts. The `popSupported` field alone does not identify the wire format.

**TrustAsia ACME Test Server:**
TrustAsia has deployed an experimental ACME test server for CSR-less issuance.

*   **Supported Signature Keys:** RSA (PS256/PSS), ECDSA, and ML-DSA.
*   **Supported KEM Keys:** ML-KEM-512, ML-KEM-768, and ML-KEM-1024 (experimental).
*   **Features:** Independent identifier validation and `pop-01` proof of key possession. Supports finalize with an empty JSON object `{}` after all authorizations are valid. The issued certificate uses the validated public key and the authorized identifiers.
*   **Test Endpoint:** <https://acme.mtc-test.trustasia.com/acme/v2/directory>

**acme.sh Client (Experimental Branch):**
An experimental implementation is available for the widely used `acme.sh` client via the `--acme-pop` flag, integrated into a dedicated feature branch.

*   **Features:** Supports the `spki` identifier, order hash binding, and the CSR-less finalize flow.
*   **Source Code:** <https://github.com/trustasia-com/acme.sh/tree/feat/acme-pop>

The authors invite working group participants to test these implementations and provide interoperability feedback to the ACME mailing list.

# Examples {#examples}

## Signature Key with DNS Identifier {#signature-key-with-dns-identifier}

A client controls `example.com` and holds a P-256 certificate key. The server advertises `popSupported`.

**Step 1: Create Order**

The client sends an account-key-authenticated JWS with the following decoded payload:

~~~
{
  "identifiers": [
    { "type": "dns", "value": "example.com" },
    { "type": "spki", "value": "<base64url(spki-1)>" }
  ]
}
~~~

The client preserves the raw payload octets as `raw_newOrder`. The value of `spki-1` is the Base64URL encoding of the canonical DER SubjectPublicKeyInfo.

**Step 2: Retrieve Order and Authorizations**

The server returns an order object with `status: "pending"`. The client locates the `spki` authorization by matching its `identifier` object, which contains a `pop-01` challenge:

~~~
{
  "status": "pending",
  "identifier": { "type": "spki", "value": "<base64url(spki-1)>" },
  "challenges": [
    {
      "type": "pop-01",
      "url": "https://acme.example.com/acme/chall/pop789",
      "status": "pending",
      "token": "LoqXcYV8q5ONbJQxbmR7SCTNo3tiAXDfowyjxAjEuX0",
      "popNonce": "<base64url(32 random octets)>"
    }
  ]
}
~~~

**Step 3: Complete Authorizations**

The client completes one of the DNS challenges. For the `spki` authorization, it computes:

~~~
newOrder_hash = SHA-256(raw_newOrder)
popNonce_octets = base64url-decode(popNonce)
to_sign = "ACME-pop-01-sig v1:" || popNonce_octets || newOrder_hash
proof = base64url(ECDSA-Sign-P1363(private_key, to_sign))
newOrderHash = base64url(newOrder_hash)
~~~

The client submits both values to the challenge URL:

~~~
{
  "proof": "<base64url signature>",
  "newOrderHash": "<base64url hash>"
}
~~~

**Step 4: Finalize**

Once both authorizations are `valid`, the order enters ready. The client sends a finalize request with an empty JSON object payload (`e30` in Base64URL):

~~~
{}
~~~

The server issues the certificate and the client polls the order URL until valid.

## KEM Key with Device Attestation {#kem-key-with-device-attestation}

An IoT device holds an ML-KEM-768 certificate key and a permanent identifier `ABCDEF123456`, using the identifier type defined in {{I-D.ietf-acme-device-attest}}.

**Step 1: Create Order**

~~~
{
  "identifiers": [
    { "type": "permanent-identifier", "value": "ABCDEF123456" },
    { "type": "spki", "value": "<base64url(ml-kem-768-spki)>" }
  ]
}
~~~

**Step 2: Retrieve Order and Authorizations**

The order has independent device attestation and spki authorizations. The spki authorization carries a `pop-01` challenge with a ciphertext:

~~~
{
  "status": "pending",
  "identifier": {
    "type": "spki",
    "value": "<base64url(ml-kem-768-spki)>"
  },
  "challenges": [
    {
      "type": "pop-01",
      "url": "https://acme.example.com/acme/chall/pop890",
      "status": "pending",
      "token": "Rg5dV14Gh1Q9pXb2nCwLr8yK7mZ4tS6vH3aJ1uE0oNw",
      "challenge_ciphertext": "<base64url(ml-kem-768-ciphertext)>"
    }
  ]
}
~~~

**Step 3: Complete Authorizations**

The client completes the device attestation challenge using a format that binds its ML-KEM-768 key to the device identifier. For the `spki` authorization, it computes the proof:

~~~
ct = base64url-decode(challenge_ciphertext)
shared_secret = ML-KEM-768.Decaps(private_key, ct)
prk = HKDF-Extract[SHA-256](salt, IKM = shared_secret)
mac_key = HKDF-Expand[SHA-256](prk,
          info = ASCII("ACME-pop-01-KEM v1"), L = 32)
newOrder_hash = SHA-256(raw_newOrder)
proof = base64url(HMAC-SHA-256(mac_key, newOrder_hash))
newOrderHash = base64url(newOrder_hash)
~~~

(The salt is the default all-zero salt from {{!RFC5869}}, Section 2.2.)

The client submits the `proof` and `newOrderHash` to the challenge URL.

**Step 4: Finalize**

After both authorizations are `valid`, the order enters `ready`. The client submits {} to the finalize URL, and the server issues the certificate.

~~~
{}
~~~

--- back

{:appendix}
# Design Decisions and Alternatives Considered {#appendix-a}

This appendix records the design trade-offs behind this document and the alternatives that were considered but not adopted.

## Why a Dedicated Authorization, Not a Challenge Attached to Certificate-Identifier Authorizations? {#why-a-dedicated-authorization-not-a-challenge-attached-to-certificate-identifier-authorizations}

Attaching the PoP challenge to each certificate identifier authorization was considered and rejected. ACME authorizations have OR semantics: any single challenge succeeding makes the authorization valid. A PoP challenge attached there would require AND semantics, changing how existing authorizations are processed. Furthermore, an order with N identifiers would require N PoP challenges for a single key, and mixing identifier control with key possession would obscure the distinction between two independent security properties.

## Why the Key is the Identifier Value {#why-the-key-is-the-identifier-value}

Carrying the key in the identifier value eliminates the need for pairing rules between two request members, validation rules for each half, and positional mapping between the `identifiers` and `authorizations` arrays. The identifier's existence is the request; the authorization is derived from it. The challenge no longer needs to repeat the key. The trade-off is a long identifier value (Section 9.1) and the need to define a canonical encoding (Section 3.2).

## Why `newOrderHash` is Necessary {#why-neworderhash-is-necessary}

Without a CSR, a malicious ACME client (or proxy) could trick a signing device into signing a `pop-01` challenge for an unintended domain, or swap the order context between orders. In the traditional CSR flow, the CSR signature covers the identifiers in the CSR. In the CSR-less flow, the proof covers `newOrderHash`. When the key holder checks the order contents as described in Section 7.2, the proxy cannot use that proof for a different set of requested identifiers.

## Why Autofinalize is Optional {#why-autofinalize-is-optional}

Because the `spki` identifier fully defines the public key at `newOrder` time, the `finalize` payload carries no information. The transition from `ready` to `processing` is therefore a routine step the server can perform on its own. Autofinalize allows the server to skip this empty round-trip. A server that advertises autofinalize may still wait for an explicit finalize request.

## Key Encoding and Future Evolution {#key-encoding-and-future-evolution}

The key is carried as a DER SubjectPublicKeyInfo, even though one motivation for this extension is to reduce encoding work for constrained clients. This tension is intentional: X.509 certificates carry keys in DER SPKI, and receiving them in the same form avoids error-prone conversions. The "no ASN.1" claim is limited to the certificate request: the client no longer constructs a PKCS#10 with complete structure and signing logic. For C509, the server checks cryptographic equivalence rather than byte identity (Section 6.3).

Future work might consider accepting JSON Web Keys (JWK) to align with the JOSE ecosystem, or accepting the native C509 CBOR encoding for a fully CBOR-native path. Neither is adopted here due to added server complexity and lack of deployment experience. Any future extension must define unambiguous conversion rules to and from the DER SPKI form used for X.509 issuance.

{:appendix}
# Document Revision History {#document-revision-history-informative}

**draft-ietf-acme-pop-00**: Initial architecture redesign. Established PoP as a dedicated authorization, with one `pop-01` challenge per order, bound to the order and not reusable across orders. Added composition rules for STAR, C509, profiles, device attestation, and RATS, along with security analysis for KEM/STAR combinations.

**draft-ietf-acme-pop-01**: Editorial and normative refinements in preparation for WGLC. Corrected IANA registrations, clarified the distinction between `unsupportedIdentifier` and `malformed`, added `popStarSupported`, and expanded the client fallback behavior.

**draft-ietf-acme-pop-02**: Architectural revision of the request model. Replaced the `pop` identifier and `popKey` field with a single `spki` identifier type whose value is the canonical SubjectPublicKeyInfo. Removed the challenge's `key` field, as the authorization identifier already carries the key. Removed the positional mapping between `identifiers` and `authorizations`, requiring clients to match authorizations by identifier value. Allowed multiple challenges in an `spki` authorization and restored the standard authorization state machine (including client-initiated deactivation). Added the mandatory `newOrderHash` member to the challenge response and the corresponding proxy MITM threat model. Introduced the optional `popAutofinalizeSupported` capability and the associated `ready` to `processing` transition.

# Acknowledgments {#acknowledgments}
{:numbered="false"}

This document has benefited from discussion and review throughout its development, beginning with the initial public-key challenge discussion on the ACME mailing list.  The authors thank Mike Ounsworth for challenging the original threat model and for pressing the document toward its core use cases; Aaron Gable for highlighting the value of a public-key identifier for CSR-less finalization and KEM keys; and Ilari Liusvaara for early protocol feedback, for the analysis of alternative designs, and for the suggestions that led to the autofinalize option and the order-hash binding.

The authors also thank John Gray, David Benjamin, Richard Barnes, Tim Hollebeek, Michael Richardson, Greg T.  Wallace, and Seo Suchan for review and revision suggestions, and the ACME Working Group chairs and participants for their discussion.
