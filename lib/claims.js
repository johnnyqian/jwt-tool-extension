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


  /* ---------- Chinese descriptions ---------- */
  const CLAIMS_ZH = {
    iss: `"iss"（issuer，签发者）声明标识签发 JWT 的主体。该声明的处理通常由应用决定。"iss" 值是包含 StringOrURI 值的区分大小写字符串。[RFC 7519, Section 4.1.1]`,
    sub: `"sub"（subject，主体）声明标识 JWT 所描述的主体。JWT 中的声明通常是对主体的陈述。主体值必须在签发者上下文中局部唯一，或者全局唯一。该声明的处理通常由应用决定。"sub" 值是包含 StringOrURI 值的区分大小写字符串。[RFC 7519, Section 4.1.2]`,
    aud: `"aud"（audience，受众）声明标识 JWT 的目标接收方。每个打算处理该 JWT 的主体都必须用受众声明中的一个值来标识自己。如果存在 "aud" 声明，而正在处理的主体无法用其中的值标识自己，则必须拒绝该 JWT。[RFC 7519, Section 4.1.3]`,
    exp: `"exp"（expiration time，过期时间）声明标识在该时间或之后 JWT 不得再被接受处理。实现者可以提供少量容差（通常不超过几分钟）以应对时钟偏差。[RFC 7519, Section 4.1.4]`,
    nbf: `"nbf"（not before，生效时间）声明标识在该时间之前 JWT 不得被接受处理。实现者可以提供少量容差（通常不超过几分钟）以应对时钟偏差。[RFC 7519, Section 4.1.5]`,
    iat: `"iat"（issued at，签发时间）声明标识 JWT 的签发时间，可用于判断 JWT 的年龄。[RFC 7519, Section 4.1.6]`,
    jti: `"jti"（JWT ID）声明为 JWT 提供唯一标识符。标识符值的分配方式必须确保同一值几乎不可能被误分配给另一个数据对象；如果应用使用多个签发者，还必须防止不同签发者生成的值发生冲突。"jti" 声明可用于防止 JWT 被重放。"jti" 值是区分大小写的字符串。该声明为可选项。[RFC 7519, Section 4.1.7]`,
    acr: `Authentication Context Class Reference（认证上下文类引用）。用于标识本次认证所满足的认证上下文的字符串。值 "0" 表示最终用户认证未满足 ISO/IEC 29115 [ISO29115] 第 1 级要求；使用长期浏览器 Cookie 进行的认证就是适合使用 "level 0" 的例子。level 0 的认证不应被用于授权访问任何有货币价值的资源。[OpenID Connect Core 1.0, Section 2]`,
    amr: `Authentication Methods References（认证方法引用）。字符串 JSON 数组，其中的值标识认证所使用的方法，例如同时使用了密码和 OTP 认证。具体取值定义超出本规范范围，使用方需要就这些值的含义达成一致，因为它们可能因上下文而异。"amr" 值是区分大小写的字符串数组。[RFC 8176, Section 1, reference values: Section 2]`,
    azp: `Authorized party（授权方），即 ID Token 签发给的 party。如果存在，必须包含该 party 的 OAuth 2.0 Client ID。仅当 ID Token 只有一个受众值且该受众不同于授权方时才需要此声明；即使授权方与唯一受众相同，也可以包含它。azp 值是包含 StringOrURI 值的区分大小写字符串。[OpenID Connect Core 1.0, Section 2]`,
    auth_time: `最终用户完成认证的时间。值为 JSON 数字，表示从 1970-01-01T00:00:00Z UTC 到该时刻经过的秒数。当请求包含 max_age，或 auth_time 被请求为 Essential Claim 时，此声明为必需；否则为可选。[OpenID Connect Core 1.0, Section 2]`,
    nonce: `用于将客户端会话与 ID Token 关联并缓解重放攻击的字符串值。该值会从认证请求原样传递到 ID Token。如果 ID Token 中存在 nonce 声明，客户端必须验证其值等于认证请求中发送的 nonce 参数；如果认证请求中包含 nonce，授权服务器必须在 ID Token 中包含 nonce 声明，且值等于请求中发送的 nonce。[OpenID Connect Core 1.0, Section 2]`,
    at_hash: `Access Token 哈希值。其值为 access_token 的 ASCII 表示字节哈希值左半部分的 base64url 编码，所用哈希算法与 ID Token 的 JOSE 头部 alg 参数所使用的哈希算法相同。例如 alg 为 RS256 时，用 SHA-256 计算 access_token 的哈希，取最左侧 128 位并进行 base64url 编码。at_hash 值是区分大小写的字符串。[OpenID Connect Core 1.0, Section 3.1.3.6]`,
    c_hash: `Code 哈希值。其值为 code 的 ASCII 表示字节哈希值左半部分的 base64url 编码，所用哈希算法与 ID Token 的 JOSE 头部 alg 参数所使用的哈希算法相同。例如 alg 为 HS512 时，用 SHA-512 计算 code 的哈希，取最左侧 256 位并进行 base64url 编码。c_hash 值是区分大小写的字符串。[OpenID Connect Core 1.0, Section 3.3.2.11]`,
    sid: `Session ID（会话 ID）：会话的字符串标识符，表示已登录最终用户在 RP 上的用户代理或设备会话。不同的 sid 值用于标识 OP 上不同的会话。sid 值只需在特定签发者上下文中唯一，其内容对 RP 不透明，语法与 OAuth 2.0 Client Identifier 相同。[OpenID Connect Front-Channel Logout 1.0, Section 2]`,
    name: `最终用户的完整显示名称，包含所有姓名部分（可能包括称谓和后缀），按最终用户的区域设置和偏好排序。[OpenID Connect Core 1.0, Section 5.1]`,
    given_name: `最终用户的名字（或多个名字）。在某些文化中，一个人可能有多个名字，全部都可以包含，并以空格分隔。[OpenID Connect Core 1.0, Section 5.1]`,
    family_name: `最终用户的姓氏（或多个姓氏）。在某些文化中，一个人可能有多个姓氏或没有姓氏，全部都可以包含，并以空格分隔。[OpenID Connect Core 1.0, Section 5.1]`,
    email: `最终用户的首选电子邮箱地址。其值必须符合 RFC 5322 addr-spec 语法。如第 5.7 节所述，RP 不得依赖此值的唯一性。[OpenID Connect Core 1.0, Section 5.1]`,
    email_verified: `如果最终用户的电子邮箱地址已经过验证则为 true，否则为 false。当该值为 true 时，表示 OP 已采取积极措施确认在验证时该邮箱由最终用户控制。验证方式取决于具体上下文以及各方所处的信任框架或合同协议。[OpenID Connect Core 1.0, Section 5.1]`,
    preferred_username: `最终用户希望 RP 称呼其的简写名称，例如 janedoe 或 j.doe。该值可以是任何有效的 JSON 字符串，包括 @、/ 或空白等特殊字符。如第 5.7 节所述，RP 不得依赖此值的唯一性。[OpenID Connect Core 1.0, Section 5.1]`,
    tid: `租户 ID：令牌所签发的 Azure AD / Microsoft Entra 租户标识符。`,
    oid: `对象 ID：租户中用户或服务主体的不可变标识符。`,
    appid: `应用 ID：请求该令牌的客户端应用。`,
    appidacr: `客户端认证方式：0 = 公共客户端，1 = 客户端密钥，2 = 客户端证书。`,
    idp: `身份提供方：令牌的签发者（例如 live.com、sts.windows.net）。`,
    idtyp: `令牌的身份类型："user" 或 "app"。`,
    ipaddr: `请求该令牌时来源的 IP 地址。`,
    puid: `用户账户的唯一且不可变的标识符。`,
    scp: `范围（Scope）：授予客户端应用的委托权限范围。`,
    roles: `授予主体的应用角色（app roles）。`,
    groups: `主体所属的组对象 ID。`,
    wids: `分配给主体的已知角色 / 组 ID。`,
    unique_name: `主体的人类可读唯一名称。`,
    upn: `主体的用户主体名称（User Principal Name）。`,
    ver: `令牌版本。`,
    rh: `用于在缓存中验证该令牌的值（刷新提示）。`,
    uti: `用于令牌重放保护的令牌唯一标识符。`,
    aio: `Microsoft Entra ID 用于记录令牌重用数据的内部声明。`,
    altsecid: `用户的备用安全标识符（旧版）。`,
    "http://schemas.microsoft.com/identity/claims/scope": `范围声明（旧版 XML 命名空间形式）。`,
    "http://schemas.microsoft.com/identity/claims/roles": `角色声明（旧版 XML 命名空间形式）。`,
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name": `名称声明（旧版 XML 命名空间形式）。`,
    alg: `"alg"（算法）头部参数标识用于保护 JWT 的加密算法。"alg" 值是包含 StringOrURI 值的区分大小写 ASCII 字符串。该头部参数必须存在，并且必须被实现理解和处理。[RFC 7515, Section 4.1.1]`,
    typ: `"typ"（类型）头部参数用于声明完整 JWT 的媒体类型，适用于应用数据结构中除 JWT 外还可能包含其他值的场景。如果存在，建议其值为 "JWT" 以表明该对象是 JWT。该头部参数为可选项。[RFC 7515, Section 4.1.9]`,
    kid: `"kid"（密钥 ID）头部参数用于提示保护 JWT 所用的密钥。该参数使签发者可以向接收方明确传达密钥变更。kid 值的结构未作规定，其值必须是区分大小写的字符串。该头部参数为可选项。[RFC 7515, Section 4.1.4]`,
    jku: `"jku"（JWK Set URL）头部参数是一个 URI，指向一组 JSON 编码公钥的资源，其中包含用于对 JWS 进行数字签名的密钥。这些密钥必须编码为 JWK Set。[RFC 7515, Section 4.1.2]`,
    jwk: `"jwk"（JSON Web Key）头部参数是与用于对 JWS 进行数字签名的密钥对应的公钥，以 JSON Web Key 表示。该头部参数为可选项。[RFC 7515, Section 4.1.3]`,
    x5u: `"x5u"（X.509 URL）头部参数是一个 URI，指向与用于对 JWS 进行数字签名的密钥对应的 X.509 公钥证书或证书链。[RFC 7515, Section 4.1.5]`,
    x5c: `"x5c"（X.509 Certificate Chain）头部参数包含与用于对 JWS 进行数字签名的密钥对应的 X.509 公钥证书或证书链，表示为 base64 编码（非 base64url）的 DER PKIX 证书值字符串的 JSON 数组。包含用于数字签名的公钥的证书必须是第一个证书。[RFC 7515, Section 4.1.6]`,
    x5t: `"x5t"（X.509 certificate SHA-1 thumbprint）头部参数是用于对 JWS 进行数字签名的 X.509 证书 DER 编码的 base64url 编码 SHA-1 指纹（即摘要）。证书指纹有时也称为证书指纹。[RFC 7515, Section 4.1.7]`,
    "x5t#S256": `"x5t#S256"（X.509 certificate SHA-256 thumbprint）头部参数是用于对 JWS 进行数字签名的 X.509 证书 DER 编码的 base64url 编码 SHA-256 指纹（即摘要）。[RFC 7515, Section 4.1.8]`,
    cty: `"cty"（内容类型）头部参数用于声明受保护内容（载荷）的媒体类型，适用于嵌套 JWT 场景。该头部参数为可选项。[RFC 7515, Section 4.1.10]`,
    crit: `"crit"（关键）头部参数表示使用了必须被理解和处理的扩展（本规范和/或 JWA 的扩展）。其值必须是一个数组，列出 JOSE 头部中使用这些扩展的头部参数名称。如果接收方不理解或不支持其中任何列出的扩展头部参数，则 JWS 无效。[RFC 7515, Section 4.1.11]`,
    enc: `加密算法：用于加密 JWE 载荷的加密算法。[RFC 7516, Section 4.1.2]`,
    zip: `压缩算法：加密前应用于明文的压缩算法（如果有）。[RFC 7516, Section 4.1.3]`
  };

  function describe(name) {
    if (global.I18N && global.I18N.getLang() === 'zh' && CLAIMS_ZH[name]) return CLAIMS_ZH[name];
    return CLAIMS[name] || null;
  }

  function isTimestampClaim(name) {
    return name === 'exp' || name === 'nbf' || name === 'iat' || name === 'auth_time';
  }

  global.JWTClaims = { CLAIMS, describe, isTimestampClaim };
})(typeof window !== 'undefined' ? window : self);