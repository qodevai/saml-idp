# Annotated SAML Transcript

A real captured session from this IdP, showing what actually crosses the wire. Timestamps, IDs, and signatures come from an actual run; your values will differ but the shape will match.

Companion to [`walkthrough.md`](./walkthrough.md) — the walkthrough tells the story, this file shows the evidence.

You can reproduce this yourself:

```bash
make run &                     # starts IdP on :5001
# In another shell:
# Generate an encoded AuthnRequest
uv run python -c "
import base64, zlib, urllib.parse
xml = '''<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_demo001\" Version=\"2.0\" IssueInstant=\"2025-01-01T12:00:00Z\" AssertionConsumerServiceURL=\"https://sp.example.com/acs\" Destination=\"http://localhost:5001/sso\"><saml:Issuer>http://sp.example.com</saml:Issuer></samlp:AuthnRequest>'''
deflated = zlib.compress(xml.encode())[2:-4]
print(urllib.parse.quote(base64.b64encode(deflated).decode(), safe=''))
"
```

---

## Exchange 1 — SP initiates SSO

### The AuthnRequest XML (before encoding)

This is what the SP wants to send us. It's not yet on the wire — SAML never carries raw XML over the HTTP-Redirect binding.

```xml
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_demo001"
    Version="2.0"
    IssueInstant="2025-01-01T12:00:00Z"
    AssertionConsumerServiceURL="https://sp.example.com/acs"
    Destination="http://localhost:5001/sso">
  <saml:Issuer>http://sp.example.com</saml:Issuer>
</samlp:AuthnRequest>
```

Length: **448 bytes**.

### After DEFLATE + base64 + URL encoding

Three-step transform per SAML Bindings §3.4.4.1:

```
DEFLATE (RFC 1951, raw — no zlib wrapper, no gzip header):
   b'\xfe\x7f\x80\x01\x00\x03o\xa9[\xb3\x05\xd1...' (280 bytes)

base64:
   fZA9a8MwEIb3/AqhPZZsyHLYBtMsgWRJ2g5dilAPbJB0ru5c8vOruC0kS+Fd7t...

URL-encode (percent-escape +, /, =):
   fZA9a8MwEIb3%2FAqhPZZsyHLYBtMsgWRJ2g5dilAPbJB0ru5c8vOruC0kS%2BFd7t...
```

**Why DEFLATE not gzip?** RFC 1951 is the raw DEFLATE algorithm. zlib (RFC 1950) wraps it with a 2-byte header and a 4-byte Adler-32 trailer; gzip (RFC 1952) wraps it differently. In Python, `zlib.compress(data)[2:-4]` strips the zlib wrapper to give you raw DEFLATE. On the decode side, `zlib.decompress(data, -15)` — the negative `wbits` tells zlib "no wrapper".

### The actual HTTP request the browser sends to us

```http
GET /sso?SAMLRequest=fZA9a8MwEIb3%2FAqhPZZsyHLYBtMsgWRJ2g5dilAPbJB0ru5c8vOruC0kS%2BFd7t7nPlt2McwwLDKmM34uyKKuMSSG1ej0khOQ44khuYgM4uEynI7QVBbmTEKegr4r%2Bb%2FCMWOWiZJWh32n3z8wkrW1Vq%2BYuaQ7XajiMS94SCwuSUnZZre1ddFz3YC1RW9aDX%2BtnijxEjFfMH9NHl%2FOx06PIjODMTxXeHVxDlh5isZ51mpfbpySk3XcDSxcIO%2FCSCywK%2BsYZtL9Rqn2dhGs2%2BT%2BF31s2Zp7ZPMTPv6z%2FwY%3D&RelayState=%2Fprotected HTTP/1.1
Host: localhost:5001
User-Agent: curl/8.11.0
Accept: */*
```

Two query parameters:
- **`SAMLRequest`** — the encoded AuthnRequest
- **`RelayState`** — `/protected` (URL-encoded to `%2Fprotected`). Opaque state the SP wants us to echo back. Typically the URL the user was originally trying to reach.

Note what's *not* here: no body (it's a GET), no authentication (the user might not even exist to us yet), no SP credentials. The request is implicitly trusted.

---

## Exchange 2 — We render a login form

### Response headers

```http
HTTP/1.1 200 OK
Server: Werkzeug/3.1.8 Python/3.11.13
Content-Type: text/html; charset=utf-8
Content-Length: 1097
```

### Response body (abridged)

```html
<!DOCTYPE html>
<html>
<head><title>IdP Login</title>
  <style>...</style>
</head>
<body>
  <h1>SAML IdP Login</h1>
  <form method="POST" action="/sso/login">
    <label>Email<input type="email" name="email" required autofocus></label>
    <label>Password<input type="password" name="password" required></label>
    <input type="hidden" name="SAMLRequest"
           value="fZA9a8MwEIb3/Aq...">
    <input type="hidden" name="RelayState" value="/protected">
    <button type="submit">Sign In</button>
  </form>
</body>
</html>
```

Note the hidden fields: `SAMLRequest` and `RelayState` ride through the login form so we don't lose them. On POST, they come back to us in the form body.

**Not shown here** (because we don't do it): CSRF protection. A real IdP login form should include a CSRF token. Otherwise a malicious page could trick an authenticated-elsewhere user into submitting a login POST with a chosen SAMLRequest.

---

## Exchange 3 — User submits credentials

### The POST request

```http
POST /sso/login HTTP/1.1
Host: localhost:5001
Content-Type: application/x-www-form-urlencoded
Content-Length: 583

email=alice%40example.com
&password=password123
&SAMLRequest=fZA9a8MwEIb3%2FAq...
&RelayState=%2Fprotected
```

Credentials in plain text. On HTTPS this is fine (TLS encrypts); on HTTP it's a disaster. The IdP MUST reject non-TLS connections in production.

### The response

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Content-Length: 5998
Set-Cookie: idp_session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZUBleGFtcGxlLmNvbSIsImRpc3BsYXlfbmFtZSI6IkFsaWNlIFNtaXRoIiwicm9sZXMiOlsiYWRtaW4iLCJ1c2VyIl0sImlhdCI6MTc3NjM0NDM5NCwiZXhwIjoxNzc2MzQ2MTk0fQ.ie9uWQdsYrpYItb2psc-8MOqE2zEJKiNVZnZRcSeaxo; Expires=Thu, 16 Apr 2026 13:29:54 GMT; Max-Age=1800; Secure; HttpOnly; Path=/; SameSite=Lax
```

### Anatomy of the `Set-Cookie` header

The `idp_session` cookie is a JWT. Three dot-separated base64url pieces:

```
Header:    eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9
           → {"alg":"HS256","typ":"JWT"}

Payload:   eyJzdWIiOiJhbGljZUBleGFtcGxlLmNvbSIsImRpc3BsYXlfbmFtZSI6IkFsaWNlIFNtaXRoIiwicm9sZXMiOlsiYWRtaW4iLCJ1c2VyIl0sImlhdCI6MTc3NjM0NDM5NCwiZXhwIjoxNzc2MzQ2MTk0fQ
           → {
               "sub":"alice@example.com",
               "display_name":"Alice Smith",
               "roles":["admin","user"],
               "iat":1776344394,
               "exp":1776346194
             }

Signature: ie9uWQdsYrpYItb2psc-8MOqE2zEJKiNVZnZRcSeaxo
           → HMAC-SHA256(header + "." + payload, JWT_SECRET)
```

Cookie flags:
- **`HttpOnly`** — not accessible via `document.cookie`, mitigates XSS session theft
- **`Secure`** — only sent over HTTPS (disabled in DEBUG mode)
- **`SameSite=Lax`** — not sent on cross-site POST requests, mitigates CSRF
- **`Max-Age=1800`** — 30 minutes, matches `exp - iat` in the JWT
- **`Path=/`** — available site-wide (cookie is not SP-specific; it's our IdP-wide session)

---

## Exchange 4 — The SAML Response (in the HTTP response body)

The body of the login POST's response contains an auto-submitting HTML form:

```html
<!DOCTYPE html>
<html>
<head><title>Redirecting…</title></head>
<body onload="document.forms[0].submit()">
  <noscript><p>JavaScript is required. Click the button below.</p></noscript>
  <form method="POST" action="https://sp.example.com/acs">
    <input type="hidden" name="SAMLResponse" value="PD94bWwgdmVyc2lvbj0...[very long]...Pjwvc2FtbHA6UmVzcG9uc2U+">
    <input type="hidden" name="RelayState" value="/protected">
    <noscript><button type="submit">Continue</button></noscript>
  </form>
</body>
</html>
```

### The SAMLResponse, decoded

```xml
<?xml version='1.0' encoding='UTF-8'?>
<samlp:Response
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="_4e527c08309a4f939b12561ad905ed9e"
    Version="2.0"
    IssueInstant="2026-04-16T12:59:54Z"
    Destination="https://sp.example.com/acs"
    InResponseTo="_demo001">
```

— Top-level envelope. `InResponseTo="_demo001"` correlates with the request's `ID="_demo001"`. `Destination` must match the SP's ACS URL.

```xml
  <saml:Issuer>http://localhost:5001/metadata</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>
  </samlp:Status>
```

— Standard success status. For failures we'd emit codes like `urn:oasis:names:tc:SAML:2.0:status:AuthnFailed`.

```xml
  <saml:Assertion
      xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
      Version="2.0"
      ID="_f93fb3cfdd734a05b332478d70692fe0"
      IssueInstant="2026-04-16T12:59:54Z">
    <saml:Issuer>http://localhost:5001/metadata</saml:Issuer>
```

— The assertion starts. Note it declares `xmlns:ds` at the Assertion level — this matters for Exclusive Canonicalization during signature verification (the namespace must be in scope wherever it's referenced).

```xml
    <ds:Signature>
      <ds:SignedInfo>
        <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
        <ds:Reference URI="#_f93fb3cfdd734a05b332478d70692fe0">
          <ds:Transforms>
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
          </ds:Transforms>
          <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
          <ds:DigestValue>ELZO1xMIEDK4mGe1qG7yCpgzkNhYUHSgDB1YJoHosic=</ds:DigestValue>
        </ds:Reference>
      </ds:SignedInfo>
      <ds:SignatureValue>afd2ms0enM7L0DPA9z719fw39zzuC07XV6umhjmwDuQS9YXDyF4hhN959wInSGMw...</ds:SignatureValue>
      <ds:KeyInfo>
        <ds:X509Data>
          <ds:X509Certificate>MIIC7jCCAdagAwIBAgIUfDqv...</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </ds:Signature>
```

The signature. Two stages:

1. **`DigestValue`** = SHA-256 of the canonicalized Assertion (with `<ds:Signature>` elided per the `enveloped-signature` transform). Here: `ELZO1xMIEDK4mGe1qG7yCpgzkNhYUHSgDB1YJoHosic=`.
2. **`SignatureValue`** = RSA-SHA256 over the canonicalized `<ds:SignedInfo>` using the IdP's private key. The `<ds:SignedInfo>` is what's actually signed, but it contains the digest, so tampering with either the assertion OR the digest value invalidates the signature.

`<ds:Reference URI="#...">` points to the element being signed by its `ID` attribute. An SP MUST verify the URI resolves to the Assertion it's examining — otherwise a `<ds:Signature>` from a different assertion could be spliced in.

```xml
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData
            InResponseTo="_demo001"
            NotOnOrAfter="2026-04-16T13:04:54Z"
            Recipient="https://sp.example.com/acs"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
```

Subject + bearer confirmation. The SP MUST:
- Match `NameID` to (or provision) a local user
- Confirm `InResponseTo` matches a pending AuthnRequest of its own
- Confirm `Recipient` matches its ACS URL
- Confirm now ≤ `NotOnOrAfter`

Skipping any of these checks opens specific attacks; see the "Known Attacks" section of the README.

```xml
    <saml:Conditions NotBefore="2026-04-16T12:58:54Z" NotOnOrAfter="2026-04-16T13:04:54Z">
      <saml:AudienceRestriction>
        <saml:Audience>http://sp.example.com</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
```

- **`NotBefore`** — 60 seconds before now (our configured skew)
- **`NotOnOrAfter`** — 5 minutes after now (our configured lifetime)
- **`Audience`** — the SP MUST reject if its own entityID isn't in this list

```xml
    <saml:AuthnStatement
        AuthnInstant="2026-04-16T12:59:54Z"
        SessionNotOnOrAfter="2026-04-16T13:14:54Z"
        SessionIndex="_f93fb3cfdd734a05b332478d70692fe0">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
```

How the user authenticated. `PasswordProtectedTransport` = password over TLS. The SP might require a stronger class (e.g., `MobileOneFactorContract`) via `<RequestedAuthnContext>` in the AuthnRequest; if we couldn't meet it, we'd return `Status=NoAuthnContext` instead.

```xml
    <saml:AttributeStatement>
      <saml:Attribute Name="displayName" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>Alice Smith</saml:AttributeValue>
      </saml:Attribute>
      <saml:Attribute Name="roles" NameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic">
        <saml:AttributeValue>admin</saml:AttributeValue>
        <saml:AttributeValue>user</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
```

The payload the SP actually cares about. Two attributes: `displayName` (single-valued) and `roles` (multi-valued). Multi-valued = multiple `<AttributeValue>` under one `<Attribute>`.

---

## Exchange 5 — Browser auto-POSTs to the SP

The browser evaluates `onload="document.forms[0].submit()"` and fires:

```http
POST /acs HTTP/1.1
Host: sp.example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 6014

SAMLResponse=PD94bWwgdmVyc2lvbj0...
&RelayState=%2Fprotected
```

We're now out of the picture. The SP verifies the signature, checks conditions, provisions a session, and redirects the user to `/protected` (the `RelayState`).

---

## Quantitative notes

Rough sizes from this capture:

| Thing | Size |
|---|---|
| AuthnRequest XML | 448 bytes |
| AuthnRequest after deflate+base64 | 336 bytes (75% of original) |
| SAMLResponse XML (signed) | 4,422 bytes |
| SAMLResponse after base64 | 5,898 bytes |
| JWT session cookie | 287 bytes |

The Response is ~10× larger than the Request, mostly because of the embedded X.509 certificate (~1 KB) and signature (~350 bytes). This is why Responses always use HTTP-POST binding: they'd routinely blow through URL-length limits.

---

## What to study next

- **`saml/assertion.py`** — annotated with spec references; compare line-by-line to the assertion above
- **`saml/parser.py`** — re-read now that you've seen the full roundtrip
- **[`walkthrough.md`](./walkthrough.md)** — narrative version of the same flow
- **[SAML Core 2.0 §3.4](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)** — the authoritative spec for the authentication request protocol
