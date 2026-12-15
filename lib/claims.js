/* JWT Studio - well-known claim descriptions (jwt.ms style Notes) */
(function (global) {
  'use strict';

  const CLAIMS = {
    /* ---------- Registered claims (RFC 7519) ---------- */
    iss: `The "iss" (issuer) claim identifies the principal that issued the JWT. The processing of this claim is generally application specific. The "iss" value is a case-sensitive string containing a StringOrURI value. [RFC 7519, Section 4.1.1]`,
    sub: `The "sub" (subject) claim identifies the principal that is the subject of the JWT. The claims in a JWT are normally statements about the subject. The subject value MUST either be scoped to be locally unique in the context of the issuer or be globally unique. The processing of this claim is generally application specific. The "sub" value is a case-sensitive string containing a StringOrURI value. [RFC 7519, Section 4.1.2]`,
    aud: `The "aud" (audience) claim identifies the recipients that the JWT is intended for. Each principal intended to process the JWT MUST identify itself with a value in the audience claim. If the principal processing the claim does not identify itself with a value in the "aud" claim when this claim is present, then the JWT MUST be rejected. [RFC 7519, Section 4.1.3]`,
    exp: `The "exp" (expiration time) claim identifies the expiration time on or after which the JWT MUST NOT be accepted for processing. Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew. [RFC 7519, Section 4.1.4]`,
    nbf: `The "nbf" (not before) claim identifies the time before which the JWT MUST NOT be accepted for processing. Implementers MAY provide for some small leeway, usually no more than a few minutes, to account for clock skew. [RFC 7519, Section 4.1.5]`,
    iat: `The "iat" (issued at) claim identifies the time at which the JWT was issued. This claim can be used to determine the age of the JWT. [RFC 7519, Section 4.1.6]`,
    jti: `The "jti" (JWT ID) claim provides a unique identifier for the JWT. The identifier value MUST be assigned in a manner that ensures that there is a negligible probability that the same value will be accidentally assigned to a different data object; if the application uses multiple issuers, collisions MUST be prevented among values produced by different issuers as well. The "jti" claim can be used to prevent the JWT from being replayed. The "jti" value is a case-sensitive string. Use of this claim is OPTIONAL. [RFC 7519, Section 4.1.7]`,

    /* ---------- OpenID Connect Core 1.0 ---------- */
    acr: `Authentication Context Class Reference. String specifying an Authentication Context Class Reference value that identifies the Authentication Context Class that the authentication performed satisfied. The value "0" indicates the End-User authentication did not meet the requirements of ISO/IEC 29115 [ISO29115] level 1. Authentication using a long-lived browser cookie, for instance, is one example where the use of "level 0" is appropriate. Authentications with level 0 SHOULD NOT be used to authorize access to any resource of any monetary value. [OpenID Connect Core 1.0, Section 2]`,
    amr: `Authentication Methods References. JSON array of strings that are identifiers for authentication methods used in the authentication. For instance, values might indicate that both password and OTP authentication methods were used. The definition of particular values to be used in the "amr" Claim is beyond the scope of this specification. Parties using this claim will need to agree upon the meanings of the values used, which may be context-specific. The "amr" value is an array of case sensitive strings. [RFC 8176, Section 1, reference values: Section 2]`,
    azp: `Authorized party - the party to which the ID Token was issued. If present, it MUST contain the OAuth 2.0 Client ID of this party. This Claim is only needed when the ID Token has a single audience value and that audience is different than the authorized party. It MAY be included even when the authorized party is the same as the sole audience. The azp value is a case sensitive string containing a StringOrURI value. [OpenID Connect Core 1.0, Section 2]`,
    auth_time: `Time when the End-User authentication occurred. Its value is a JSON number representing the number of seconds from 1970-01-01T00:00:00Z as measured in UTC until the date/time. When a max_age request is made or when auth_time is requested as an Essential Claim, then this Claim is REQUIRED; otherwise, its inclusion is OPTIONAL. [OpenID Connect Core 1.0, Section 2]`,
    nonce: `String value used to associate a Client session with an ID Token, and to mitigate replay attacks. The value is passed through unmodified from the Authentication Request to the ID Token. If present in the ID Token, Clients MUST verify that the nonce Claim Value is equal to the value of the nonce parameter sent in the Authentication Request. If present in the Authentication Request, Authorization Servers MUST include a nonce Claim in the ID Token with the Claim Value being the nonce value sent in the Authentication Request. [OpenID Connect Core 1.0, Section 2]`,
    at_hash: `Access Token hash value. Its value is the base64url encoding of the left-most half of the hash of the octets of the ASCII representation of the access_token value, where the hash algorithm used is the hash algorithm used in the alg Header Parameter of the ID Token's JOSE Header. For instance, if the alg is RS256, hash the access_token value with SHA-256, then take the left-most 128 bits and base64url encode them. The at_hash value is a case sensitive string. [OpenID Connect Core 1.0, Section 3.1.3.6]`,
    c_hash: `Code hash value. Its value is the base64url encoding of the left-most half of the hash of the octets of the ASCII representation of the code value, where the hash algorithm used is the hash algorithm used in the alg Header Parameter of the ID Token's JOSE Header. For instance, if the alg is HS512, hash the code value with SHA-512, then take the left-most 256 bits and base64url encode them. The c_hash value is a case sensitive string. [OpenID Connect Core 1.0, Section 3.3.2.11]`,
    sid: `Session ID - String identifier for a Session. This represents a Session of a User Agent or device for a logged-in End-User at an RP. Different sid values are used to identify distinct sessions at an OP. The sid value need only be unique in the context of a particular issuer. Its contents are opaque to the RP. Its syntax is the same as an OAuth 2.0 Client Identifier. [OpenID Connect Front-Channel Logout 1.0, Section 2]`,

    /* ---------- OpenID Connect standard claims (Section 5.1) ---------- */
    name: `End-User's full name in displayable form including all name parts, possibly including titles and suffixes, ordered according to the End-User's locale and preferences. [OpenID Connect Core 1.0, Section 5.1]`,
    given_name: `Given name(s) or first name(s) of the End-User. Note that in some cultures, people can have multiple given names; all can be present, with the names being separated by space characters. [OpenID Connect Core 1.0, Section 5.1]`,
    family_name: `Surname(s) or last name(s) of the End-User. Note that in some cultures, people can have multiple family names or no family name; all can be present, with the names being separated by space characters. [OpenID Connect Core 1.0, Section 5.1]`,
    email: `End-User's preferred e-mail address. Its value MUST conform to the RFC 5322 addr-spec syntax. The RP MUST NOT rely upon this value being unique, as discussed in Section 5.7. [OpenID Connect Core 1.0, Section 5.1]`,
    email_verified: `True if the End-User's e-mail address has been verified; otherwise false. When this Claim Value is true, this means that the OP took affirmative steps to ensure that this e-mail address was controlled by the End-User at the time the verification was performed. The means by which an e-mail address is verified is context-specific, and dependent upon the trust framework or contractual agreements within which the parties are operating. [OpenID Connect Core 1.0, Section 5.1]`,
    preferred_username: `Shorthand name by which the End-User wishes to be referred to at the RP, such as janedoe or j.doe. This value MAY be any valid JSON string including special characters such as @, /, or whitespace. The RP MUST NOT rely upon this value being unique, as discussed in Section 5.7. [OpenID Connect Core 1.0, Section 5.1]`,

    /* ---------- Microsoft / Entra ID claims ---------- */
    tid: `Tenant ID: the Azure AD / Microsoft Entra tenant identifier that the token was issued for.`,
    oid: `Object ID: the immutable identifier of the user or service principal in the tenant.`,
    appid: `Application ID: the client application that requested the token.`,
    appidacr: `How the client authenticated: 0 = public client, 1 = client secret, 2 = client certificate.`,
    idp: `Identity Provider: the issuer of the token (e.g. live.com, sts.windows.net).`,
    idtyp: `Identity type of the token: "user" or "app".`,
    ipaddr: `The IP address the token was requested from.`,
    puid: `A unique, immutable identifier for a user account.`,
    scp: `Scope: the delegated scopes granted to the client application.`,
    roles: `Application roles granted to the subject (app roles).`,
    groups: `Group object IDs that the subject is a member of.`,
    wids: `Well-known role / group IDs assigned to the subject.`,
    unique_name: `A human-readable, unique name of the subject.`,
    upn: `User Principal Name of the subject.`,
    ver: `Token version.`,
    rh: `A value used to validate the token in a cache (refresh hint).`,
    uti: `Token unique identifier used for token replay protection.`,
    aio: `An internal claim used by Microsoft Entra ID to record data for token reuse.`,
    altsecid: `An alternate security identifier for the user (legacy).`,
    "http://schemas.microsoft.com/identity/claims/scope": `Scope claim (legacy XML namespace form).`,
    "http://schemas.microsoft.com/identity/claims/roles": `Roles claim (legacy XML namespace form).`,
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": `Name claim (legacy XML namespace form).`,

    /* ---------- JOSE header parameters (RFC 7515) ---------- */
    alg: `The "alg" (algorithm) Header Parameter identifies the cryptographic algorithm used to secure the JWT. The "alg" value is a case-sensitive ASCII string containing a StringOrURI value. This Header Parameter MUST be present and MUST be understood and processed by implementations. [RFC 7515, Section 4.1.1]`,
    typ: `The "typ" (type) Header Parameter is used by JWT applications to declare the media type of this complete JWT. This is intended for use by the JWT application when values that are not JWTs could also be present in an application data structure that can contain a JWT object. If present, it is RECOMMENDED that its value be "JWT" to indicate that this object is a JWT. Use of this Header Parameter is OPTIONAL. [RFC 7515, Section 4.1.9]`,
    kid: `The "kid" (key ID) Header Parameter is a hint indicating which key was used to secure the JWT. This parameter allows originators to explicitly signal a change of key to recipients. The structure of the "kid" value is unspecified. Its value MUST be a case-sensitive string. Use of this Header Parameter is OPTIONAL. [RFC 7515, Section 4.1.4]`,
    jku: `The "jku" (JWK Set URL) Header Parameter is a URI that refers to a resource for a set of JSON-encoded public keys, one of which corresponds to the key used to digitally sign the JWS. The keys MUST be encoded as a JWK Set. [RFC 7515, Section 4.1.2]`,
    jwk: `The "jwk" (JSON Web Key) Header Parameter is the public key that corresponds to the key used to digitally sign the JWS. This key is represented as a JSON Web Key. Use of this Header Parameter is OPTIONAL. [RFC 7515, Section 4.1.3]`,
    x5u: `The "x5u" (X.509 URL) Header Parameter is a URI that refers to a resource for the X.509 public key certificate or certificate chain corresponding to the key used to digitally sign the JWS. [RFC 7515, Section 4.1.5]`,
    x5c: `The "x5c" (X.509 Certificate Chain) Header Parameter contains the X.509 public key certificate or certificate chain corresponding to the key used to digitally sign the JWS. The certificate or certificate chain is represented as a JSON array of base64-encoded (not base64url-encoded) DER PKIX certificate value strings. The certificate containing the public key corresponding to the key used to digitally sign the JWS MUST be the first certificate. [RFC 7515, Section 4.1.6]`,
    x5t: `The "x5t" (X.509 certificate SHA-1 thumbprint) Header Parameter is a base64url-encoded SHA-1 thumbprint (a.k.a. digest) of the DER encoding of the X.509 certificate corresponding to the key used to digitally sign the JWS. Note that certificate thumbprints are also sometimes known as certificate fingerprints. [RFC 7515, Section 4.1.7]`,
    "x5t#S256": `The "x5t#S256" (X.509 certificate SHA-256 thumbprint) Header Parameter is a base64url-encoded SHA-256 thumbprint (a.k.a. digest) of the DER encoding of the X.509 certificate corresponding to the key used to digitally sign the JWS. [RFC 7515, Section 4.1.8]`,
    cty: `The "cty" (content type) Header Parameter is used by JWT applications to declare the media type of the secured content (the payload). This is intended for use by the JWT application when nested JWTs are used. Use of this Header Parameter is OPTIONAL. [RFC 7515, Section 4.1.10]`,
    crit: `The "crit" (critical) Header Parameter indicates that extensions to this specification and/or JWA are being used that MUST be understood and processed. Its value MUST be an array listing the Header Parameter names present in the JOSE Header that use those extensions. If any of the listed extension Header Parameters are not understood and supported by the recipient, then the JWS is invalid. [RFC 7515, Section 4.1.11]`,

    /* ---------- JWE (when the token is encrypted) ---------- */
    enc: `Encryption Algorithm: the cryptographic algorithm used to encrypt the JWE's payload. [RFC 7516, Section 4.1.2]`,
    zip: `Compression Algorithm: a compression algorithm applied to the plaintext before encryption, if any. [RFC 7516, Section 4.1.3]`
  };

  function describe(name) {
    return CLAIMS[name] || null;
  }

  function isTimestampClaim(name) {
    return name === 'exp' || name === 'nbf' || name === 'iat' || name === 'auth_time';
  }

  global.JWTClaims = { CLAIMS, describe, isTimestampClaim };
})(typeof window !== 'undefined' ? window : self);