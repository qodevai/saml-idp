# SAML 2.0 SSO Walkthrough

A narrative tour of a complete SP-initiated Single Sign-On flow, following the SAML Web Browser SSO Profile (OASIS SAML Profiles 2.0 §4.1).

This document tells the story. For a raw wire-format transcript, see [`transcript.md`](./transcript.md).

---

## The cast

- **User** — a person with a browser
- **Service Provider (SP)** — the application the user wants to access. Trusts the IdP to authenticate users.
- **Identity Provider (IdP)** — this codebase. Owns the user directory and authentication. Issues signed assertions vouching for the user.

SAML's trust model: the SP never sees the user's password. It trusts the IdP's cryptographic signature on an assertion that says "user X authenticated at time Y with method Z".

---

## Stage 1: The user tries to access a protected resource

The user navigates to `https://sp.example.com/protected`. The SP checks for a local session, finds none, and decides to initiate SSO.

The SP builds a `<samlp:AuthnRequest>`:

```xml
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_test123"
    Version="2.0"
    IssueInstant="2025-01-01T00:00:00Z"
    AssertionConsumerServiceURL="https://sp.example.com/acs"
    Destination="http://localhost:5001/sso">
  <saml:Issuer>http://sp.example.com</saml:Issuer>
</samlp:AuthnRequest>
```

Spec reference: [SAML Core §3.4.1](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf).

Key fields:
- **`ID`** — a unique request identifier. We'll echo this back as `InResponseTo` in our Response so the SP can correlate the two.
- **`AssertionConsumerServiceURL`** — where we should POST the Response. An SP typically has one ACS but can have several (e.g., per binding).
- **`Issuer`** — the SP's globally unique identifier (its `entityID`).
- **`Destination`** — our SSO endpoint URL. We should verify this matches us (prevents a malicious SP from using our assertion elsewhere).

### HTTP-Redirect binding: the URL gymnastics

The SP now needs to send this XML to us through the user's browser. The Web SSO profile supports two bindings for the request; HTTP-Redirect is most common because it's a single HTTP redirect (no intermediate HTML page).

But URLs have length limits, and XML is bulky. SAML Bindings §3.4.4.1 specifies a three-step encoding:

1. **DEFLATE compress** the XML (raw deflate — RFC 1951 — NOT zlib's RFC 1950 wrapper)
2. **Base64 encode** the compressed bytes
3. **URL-encode** the result and put it in `?SAMLRequest=`

```python
compressed = zlib.compress(xml_bytes)[2:-4]  # strip zlib header and trailing checksum
b64 = base64.b64encode(compressed)
url = f"{idp_sso_url}?SAMLRequest={urllib.parse.quote(b64)}&RelayState=/protected"
```

The `RelayState` parameter is opaque-to-us state the SP wants to preserve across the round-trip (typically the URL the user originally requested). We MUST echo it back unchanged.

The SP returns a `302 Redirect` pointing the user's browser at us.

---

## Stage 2: We receive the AuthnRequest

The browser arrives at our `/sso` endpoint with a URL like:

```
GET /sso?SAMLRequest=fZBBa8Mw...&RelayState=%2Fprotected
```

In `saml/parser.py`, we reverse the encoding:

```python
padded = saml_request_b64 + "=" * (-len(saml_request_b64) % 4)  # re-pad base64
raw = base64.b64decode(padded)
raw = zlib.decompress(raw, -15)  # wbits=-15 = raw deflate
root = etree.fromstring(raw)
```

Two subtle points:
- **Base64 padding** (`=`) is often stripped during URL encoding because `=` has reserved meaning in query strings. We re-pad defensively — any valid base64 string has length divisible by 4.
- **`zlib.decompress(raw, -15)`** — the negative `wbits` tells zlib there's no header/footer. If you use `zlib.decompress(raw)` you'll get `zlib.error: incorrect header check`, which is one of the classic "why doesn't this work" moments in SAML implementations.

We extract `ID`, `AssertionConsumerServiceURL`, and `Issuer` and now know:
- Who's asking (SP's entityID)
- Where to send the answer (ACS URL)
- What to say "InResponseTo" (the request ID)

**What we should also do but don't** (for brevity): look up the SP in our metadata registry and verify that:
- The `AssertionConsumerServiceURL` is one of the SP's registered endpoints (prevents assertion redirection attacks)
- If `WantAuthnRequestsSigned=true` is set for this SP, validate the request signature

---

## Stage 3: Authenticating the user

Now we need a real live human. We check for a JWT cookie (`idp_session`). If absent or invalid, we render a login form:

```html
<form method="POST" action="/sso/login">
  <input type="email" name="email" required>
  <input type="password" name="password" required>
  <input type="hidden" name="SAMLRequest" value="{{ saml_request }}">
  <input type="hidden" name="RelayState" value="{{ relay_state }}">
  <button type="submit">Sign In</button>
</form>
```

The `SAMLRequest` and `RelayState` ride along in hidden fields so we don't lose them across the login roundtrip.

On submit, `sso_login()` calls `UserStore.validate_credentials()`, which does a bcrypt comparison. Bcrypt's `checkpw()` is constant-time, which matters because a naive `password_hash == input` comparison can leak password length and prefix information via timing side channels.

On success, we issue a JWT:

```python
payload = {
    "sub": user["email"],
    "display_name": user["display_name"],
    "roles": user["roles"],
    "iat": now,
    "exp": now + timedelta(minutes=30),
}
token = jwt.encode(payload, JWT_SECRET, algorithm="HS256")
```

The JWT is set as an `HttpOnly`, `SameSite=Lax` cookie. The next time this user lands at `/sso` (e.g., initiating SSO to a *different* SP), we skip the login form — one login, many applications. That's the "single sign-on" part.

Why JWT specifically? It's stateless. Our IdP keeps *no* session state on disk. Authenticate once, verify the cookie signature on every subsequent request. The trade-off: we can't invalidate a JWT before its `exp` without building a revocation list.

---

## Stage 4: Building the Assertion

This is the heart of SAML — the document that, once signed, tells the SP "this is who the user is".

### Element order matters

The XML schema for `<saml:Assertion>` (SAML Core §2.3.3) mandates strict child element order:

```
Issuer, Signature?, Subject?, Conditions?, Advice?, Statement*
```

A schema-invalid assertion is, to most SPs, a silent `401`. One of the most common implementation errors is putting `<ds:Signature>` in the wrong place — even if it's cryptographically valid.

### The Signature placeholder trick

We need `<ds:Signature>` as child #2 (between `Issuer` and `Subject`). But the signing library computes the signature based on the serialized XML, so we can't insert it first.

Solution (standard XMLDSig pattern): put a placeholder element where the signature belongs, then ask the signer to replace it:

```python
# 2. Signature placeholder
etree.SubElement(assertion, DS + "Signature", attrib={"Id": "placeholder"})
```

When `signxml.XMLSigner.sign()` runs, it finds the `Id="placeholder"` element and replaces it with the real signed `<ds:Signature>`. The final serialized assertion has everything in the right place.

### The Subject

```xml
<saml:Subject>
  <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">
    alice@example.com
  </saml:NameID>
  <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
    <saml:SubjectConfirmationData
        InResponseTo="_test123"
        NotOnOrAfter="2025-01-01T00:05:00Z"
        Recipient="https://sp.example.com/acs"/>
  </saml:SubjectConfirmation>
</saml:Subject>
```

- **`NameID`** with `Format=emailAddress` is how we identify the user. Alternatives include `persistent` (opaque per-SP pseudonyms, good for privacy), `transient` (per-session throwaway IDs), and `unspecified`.
- **`Method=bearer`** (SAML Profiles §3.3) — the SP trusts *anyone* who possesses this assertion. This is the standard Web SSO profile. The alternative, `holder-of-key`, requires the subject to prove possession of a private key, but is impractical for browser-based flows.
- **`InResponseTo`** cross-references the AuthnRequest.
- **`NotOnOrAfter`** and **`Recipient`** limit when and where this bearer assertion is valid.

### The Conditions

```xml
<saml:Conditions NotBefore="2025-01-01T00:00:00Z" NotOnOrAfter="2025-01-01T00:05:00Z">
  <saml:AudienceRestriction>
    <saml:Audience>http://sp.example.com</saml:Audience>
  </saml:AudienceRestriction>
</saml:Conditions>
```

- **`NotBefore`** — the assertion is invalid before this time. We subtract a 60-second skew from "now" to tolerate clock drift. Without this, an SP whose clock is a few seconds fast will reject valid assertions.
- **`NotOnOrAfter`** — absolute expiry. Short (5 min) limits the replay window. SAML Core §2.5.1.2 recommends "a short interval".
- **`AudienceRestriction`** — the SP MUST check that its own `entityID` appears here. Without this, a compromised SP could replay an assertion to a different SP.

### The AuthnStatement

```xml
<saml:AuthnStatement
    AuthnInstant="2025-01-01T00:00:00Z"
    SessionNotOnOrAfter="2025-01-01T00:15:00Z"
    SessionIndex="_assertionId">
  <saml:AuthnContext>
    <saml:AuthnContextClassRef>
      urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport
    </saml:AuthnContextClassRef>
  </saml:AuthnContext>
</saml:AuthnStatement>
```

- **`AuthnInstant`** — when the user actually authenticated (may differ from `IssueInstant` if the session is cached).
- **`SessionNotOnOrAfter`** — the SP can use this as a hint for how long to trust the session.
- **`SessionIndex`** — lets the IdP target this specific SP session during Single Logout.
- **`AuthnContextClassRef`** — *how* the user authenticated. `PasswordProtectedTransport` = password over TLS. Other values include `Password` (no TLS), `TLSClient` (client cert), `MobileOneFactorContract`, `TimeSyncToken` (TOTP), etc. SPs can require specific methods in the AuthnRequest's `<RequestedAuthnContext>`.

### The AttributeStatement

```xml
<saml:AttributeStatement>
  <saml:Attribute Name="displayName" NameFormat="...basic">
    <saml:AttributeValue>Alice Smith</saml:AttributeValue>
  </saml:Attribute>
  <saml:Attribute Name="roles" NameFormat="...basic">
    <saml:AttributeValue>admin</saml:AttributeValue>
    <saml:AttributeValue>user</saml:AttributeValue>
  </saml:Attribute>
</saml:AttributeStatement>
```

Arbitrary name-value pairs the SP needs: display name, email, group memberships, employee ID, whatever was agreed during metadata exchange. Multi-valued attributes (like `roles`) are just multiple `<AttributeValue>` children under one `<Attribute>`.

---

## Stage 5: Signing

Now we sign the Assertion (SAML Profiles §4.1.4.3 requires either the Response or the Assertion to be signed; we sign the Assertion because that's where trust-sensitive data lives).

```python
signer = XMLSigner(
    method=SignatureConstructionMethod.enveloped,
    signature_algorithm=SignatureMethod.RSA_SHA256,
    digest_algorithm=DigestAlgorithm.SHA256,
    c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
)
signed_assertion = signer.sign(assertion, key=key_bytes, cert=cert_bytes)
```

What each choice means:

- **Enveloped signature** (XMLDSig §4.4.3): the `<ds:Signature>` sits *inside* the element being signed. Alternatives: `enveloping` (signed data inside signature) and `detached` (references data elsewhere). SAML always uses enveloped.
- **RSA-SHA256**: SHA-1 is deprecated (broken in practice since ~2017). RSA key size is 2048 bits (generated by our self-signed cert).
- **Exclusive XML Canonicalization** (`xml-exc-c14n`): produces a canonical byte-exact form of the XML so signer and verifier hash the same thing. "Exclusive" excludes ancestor namespace declarations that aren't actually used in the subtree — critical because SAML assertions can be moved between documents (e.g., extracted from a Response) and inclusive c14n would break the signature in that case.

After signing, the `<ds:Signature>` contains:

```xml
<ds:Signature>
  <ds:SignedInfo>
    <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
    <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
    <ds:Reference URI="#_assertionId">
      <ds:Transforms>
        <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      </ds:Transforms>
      <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
      <ds:DigestValue>[base64 SHA-256 of canonicalized assertion]</ds:DigestValue>
    </ds:Reference>
  </ds:SignedInfo>
  <ds:SignatureValue>[base64 RSA signature of SignedInfo]</ds:SignatureValue>
  <ds:KeyInfo>
    <ds:X509Data>
      <ds:X509Certificate>[base64 DER cert]</ds:X509Certificate>
    </ds:X509Data>
  </ds:KeyInfo>
</ds:Signature>
```

Two stages of cryptography:
1. **Digest**: SHA-256 of the canonicalized (minus `<ds:Signature>` itself, per the `enveloped-signature` transform) assertion. This is the `<ds:DigestValue>`.
2. **Signature**: RSA-SHA256 signs the canonicalized `<ds:SignedInfo>` element (which contains the digest). This is the `<ds:SignatureValue>`.

Verification on the SP side: re-canonicalize the assertion, compute SHA-256, compare with `DigestValue`; then verify the RSA signature over `SignedInfo`.

---

## Stage 6: Wrapping in a Response

```xml
<samlp:Response
    ID="_responseId"
    Version="2.0"
    IssueInstant="..."
    Destination="https://sp.example.com/acs"
    InResponseTo="_test123">
  <saml:Issuer>http://localhost:5001/metadata</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
  <saml:Assertion>...signed...</saml:Assertion>
</samlp:Response>
```

The Response is the outer envelope. It has:
- **`Destination`**: the SP's ACS URL (SP validates this matches its own endpoint)
- **`InResponseTo`**: echoes the AuthnRequest's `ID`
- **`Status`**: success/failure indicator. Failure codes include `AuthnFailed`, `NoAuthnContext`, `InvalidNameIDPolicy`, etc.

We don't sign the Response (only the Assertion). This is allowed by SAML Profiles §4.1.4.3 — either must be signed, not necessarily both.

Finally, we base64-encode the whole thing for carriage in an HTML form.

---

## Stage 7: The auto-POST bounce

We can't redirect the browser with the `SAMLResponse` in the URL — Response bodies are much larger than AuthnRequests (the cert alone is ~1 KB) and easily exceed URL length limits.

Instead, we use the HTTP-POST binding (SAML Bindings §3.5): we return an HTML page with an auto-submitting form:

```html
<body onload="document.forms[0].submit()">
  <form method="POST" action="https://sp.example.com/acs">
    <input type="hidden" name="SAMLResponse" value="...base64...">
    <input type="hidden" name="RelayState" value="/protected">
    <noscript><button type="submit">Continue</button></noscript>
  </form>
</body>
```

The user sees a brief flash of whitespace, then they're at the SP. With JavaScript disabled, the `<noscript>` fallback shows a Continue button.

Notice: **the IdP and SP never communicate directly**. All SAML traffic rides the user's browser ("front-channel" — a term of art in federation). This is what lets SAML work across network boundaries and firewalls. It's also why CSRF, replay, and XSS considerations are so critical.

---

## Stage 8: SP-side verification

The SP receives the POST, base64-decodes the `SAMLResponse`, and:

1. **Parses** the XML.
2. **Verifies the signature** on the Assertion against the IdP's cert (from IdP metadata, not from the embedded `<ds:KeyInfo>` — trust the metadata, not the message).
3. **Checks the Assertion**:
   - `Issuer` matches the expected IdP
   - `InResponseTo` matches a request we sent (SP tracks outstanding request IDs)
   - `Destination` / `Recipient` match our ACS URL
   - `Conditions/NotBefore` ≤ now ≤ `Conditions/NotOnOrAfter`
   - `AudienceRestriction/Audience` contains our entityID
   - `SubjectConfirmation/NotOnOrAfter` hasn't passed
4. **Extracts attributes** and creates a local session.
5. **Redirects** the user to `RelayState` (the original requested URL).

Any failure → reject the assertion and don't log the user in.

For a runnable version of this verification, see [`examples/sp_verifier.py`](../examples/sp_verifier.py).

---

## Where to go from here

- **Try the attack examples** in the README to see what breaks when validation is skipped.
- **Read `transcript.md`** for a compact reference of what the wire format actually looks like.
- **Run `make test`** to see the test suite — many tests are labeled by scenario (valid, expired, wrong-audience) and serve as executable documentation.
- **Read the SAML Core 2.0 spec** (PDF, ~80 pages). Despite a reputation for being dense, it's well-organized; the narrative above is essentially §3.4 + §2.3 + §2.5 + §2.7.
