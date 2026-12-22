/* JWT Studio - lightweight i18n (English / Chinese) */
(function (global) {
  'use strict';

  const STORAGE_KEY = 'jwt-lang';
  const HTML_LANG = { en: 'en', zh: 'zh-CN' };

  const DICT = {
    en: {
      /* topbar */
      'app.tagline': 'Decode, encode and verify JSON Web Tokens (JWT)',
      'topbar.about': 'About',
      'topbar.language': 'Language',
      'theme.switchToLight': 'Switch to light theme',
      'theme.switchToDark': 'Switch to dark theme',
      'nav.decode': 'Decode',
      'nav.encode': 'Encode',
      'nav.verify': 'Verify',
      'nav.sts': 'STS',
      'nav.keys': 'Keys',
      'nav.history': 'History',
      'common.close': 'Close',
      'common.copy': 'Copy',
      'common.refresh': 'Refresh',

      /* decode */
      'decode.encodedToken': 'Encoded Token',
      'decode.sample': 'Sample',
      'decode.clear': 'Clear',
      'decode.paste': 'Paste',
      'decode.placeholder': 'Paste a JWT here. It is decoded locally in your browser - nothing is sent to any server.',
      'decode.header': 'Header',
      'decode.claims': 'Claims',
      'decode.claimsTitle': 'Show claim descriptions',
      'decode.copy': 'Copy',
      'decode.payload': 'Payload',
      'decode.signature': 'Signature',

      /* encode */
      'encode.header': 'Header',
      'encode.payload': 'Payload',
      'encode.loadSample': 'Load sample',
      'encode.signing': 'Signing',
      'encode.algorithm': 'Algorithm',
      'encode.secretKey': 'Secret / Key',
      'encode.keyPlaceholder': 'HS*: text secret.  RS/PS/ES/EdDSA*: PEM private key.',
      'encode.run': 'Sign & Generate',
      'encode.generatedToken': 'Generated Token',
      'encode.copy': 'Copy',

      /* verify */
      'verify.encodedToken': 'Encoded Token',
      'verify.useFromDecode': 'Use token from Decode',
      'verify.paste': 'Paste',
      'verify.tokenPlaceholder': 'Paste the JWT you want to verify.',
      'verify.header': 'Header',
      'verify.copy': 'Copy',
      'verify.secretPublicKey': 'Secret / Public Key',
      'verify.autoFetch': 'Auto Fetch',
      'verify.autoFetchTitle': "Fetch the signing key for this token's kid from STS",
      'verify.fromSts': 'From STS',
      'verify.keyPlaceholder': 'HS*: text secret.  RS/PS/ES/EdDSA*: PEM public key.',
      'verify.run': 'Verify signature',
      'verify.result': 'Result',

      /* history */
      'history.recent': 'Recent tokens',
      'history.searchPlaceholder': 'Search tokens…',
      'history.export': 'Export',
      'history.deleteAll': 'Delete All',

      /* sts */
      'sts.title': 'STS endpoints',
      'sts.addEndpoint': 'Add endpoint',
      'sts.hint': 'OpenID Connect discovery documents (.well-known/openid-configuration) for Security Token Services. Expand an endpoint to view its metadata and signing keys.',

      /* keys */
      'keys.title': 'Key management',
      'keys.import': 'Import',
      'keys.generate': 'Generate',
      'keys.hint': 'Generate or import keys for signing (Encode) and verifying (Verify). Keys are stored locally in your browser.',

      /* about */
      'about.title': 'About',
      'about.desc': 'Decode, encode and verify JSON Web Tokens (JWT).',

      /* sts modal */
      'stsModal.title': 'Add STS endpoint',
      'stsModal.tenant': 'Tenant',
      'stsModal.tenantLabel': 'Tenant ID or domain',
      'stsModal.custom': 'Custom',
      'stsModal.baseUrl': 'Base URL',
      'stsModal.baseUrlPlaceholder': 'https://login.example.com',
      'stsModal.placeholderCommon': 'common',
      'stsModal.baseUrlHint': '.well-known/openid-configuration is appended automatically.',
      'stsModal.cancel': 'Cancel',
      'stsModal.add': 'Add',

      /* keys modal */
      'keysModal.title': 'Signing keys from STS',
      'keysModal.endpoint': 'STS endpoint',
      'keysModal.prev': 'Previous keys',
      'keysModal.next': 'Next keys',

      /* keygen modal */
      'keygen.title': 'Generate key',
      'keygen.name': 'Name',
      'keygen.namePlaceholder': 'My signing key',
      'keygen.size': 'Size / Curve',
      'keygen.cancel': 'Cancel',
      'keygen.generate': 'Generate',

      /* keyimport modal */
      'keyimport.title': 'Import key',
      'keyimport.name': 'Name',
      'keyimport.namePlaceholder': 'Imported key',
      'keyimport.algorithm': 'Algorithm',
      'keyimport.dataLabel': 'PEM, JWK, or HMAC secret',
      'keyimport.dataPlaceholder': '-----BEGIN PUBLIC KEY----- ...\nor a JWK: {"kty":"RSA",...}\nor a plain HMAC secret',
      'keyimport.cancel': 'Cancel',
      'keyimport.import': 'Import',

      /* dynamic JS strings */
      'js.noKid': '(no kid)',
      'js.copied': 'Copied to clipboard',
      'js.copyFailed': 'Copy failed',
      'js.nothingToCopy': 'Nothing to copy',
      'js.emptyArray': '(empty array)',
      'js.none': '(none)',
      'js.unableUseKey': 'Unable to use key: {message}',
      'js.keyLoadedForKid': 'Key loaded for kid {kid}',
      'js.pasteValidTokenFirst': 'Paste a valid token first',
      'js.tokenNoKid': 'This token has no kid header',
      'js.noStsEndpoints': 'No STS endpoints configured',
      'js.lookingUpKid': 'Looking up kid {kid}…',
      'js.kidNotFound': 'No signing key with that kid found in the configured STS',
      'js.validStructurePresent': 'Valid JWT structure. signature is present. Decoded locally.',
      'js.validStructureMissing': 'Valid JWT structure. signature is missing. Decoded locally.',
      'js.tokenExpired': 'Token has EXPIRED ({time}).',
      'js.tokenNotYetValid': 'Token is not yet valid (nbf is in the future).',
      'js.clipboardDenied': 'Clipboard access denied',
      'js.clipboardEmpty': 'Clipboard is empty',
      'js.headerJsonError': 'Header JSON error: {message}',
      'js.payloadJsonError': 'Payload JSON error: {message}',
      'js.provideKeyFor': 'Provide a secret/key for {alg}.',
      'js.tokenGenerated': 'Token generated with {alg}.',
      'js.signingFailed': 'Signing failed: {message}',
      'js.noTokenInDecode': 'No token in Decode tab',
      'js.pasteTokenToVerify': 'Paste a token to verify.',
      'js.verifying': 'Verifying…',
      'js.signatureValid': '✓ Signature is valid.',
      'js.signatureInvalid': '✗ Signature is invalid.',
      'js.noTokensYet': 'No tokens yet. Decoded and generated tokens appear here.',
      'js.noMatchingTokens': 'No matching tokens.',
      'js.pinned': 'Pinned',
      'js.today': 'Today',
      'js.yesterday': 'Yesterday',
      'js.pin': 'Pin',
      'js.unpin': 'Unpin',
      'js.load': 'Load',
      'js.delete': 'Delete',
      'js.tokenDeleted': 'Token deleted',
      'js.allTokensDeleted': 'All tokens deleted',
      'js.nothingToExport': 'Nothing to export',
      'js.historyExported': 'History exported',
      'js.noStsEndpointsAdd': 'No STS endpoints. Add one above.',
      'js.loading': 'Loading…',
      'js.urls': 'URLs',
      'js.noUrlFields': 'No URL fields.',
      'js.signingKeys': 'Signing keys',
      'js.loadingSigningKeys': 'Loading signing keys…',
      'js.noJwksUri': 'No jwks_uri in the discovery document.',
      'js.noJwksUriError': 'No jwks_uri in the discovery document',
      'js.rawMetadata': 'Raw metadata',
      'js.expand': 'Expand',
      'js.collapse': 'Collapse',
      'js.openInBrowser': 'Open in Browser',
      'js.failedToLoad': 'Failed to load: {message}',
      'js.cachedAt': 'Cached at {time} {offset}',
      'js.noKeysFound': 'No keys found.',
      'js.failedToLoadKeys': 'Failed to load keys: {message}',
      'js.pleaseValidValue': 'Please enter a valid value',
      'js.pleaseValidUrl': 'Please enter a valid URL',
      'js.noStsConfigured': 'No STS endpoints configured. Add one in the STS tab.',
      'js.noSigningKeysFound': 'No signing keys found',
      'js.keysFrom': '{count} key(s) from {issuer}',
      'js.keyLoadedIntoVerifyField': 'Key loaded into Secret / Public Key',
      'js.keyLoadedIntoEncode': 'Key loaded into Encode',
      'js.keyLoadedIntoVerify': 'Key loaded into Verify',
      'js.keyDeleted': 'Key deleted',
      'js.noKeysYet': 'No keys yet. Generate or import one above.',
      'js.secret': 'Secret',
      'js.publicKey': 'Public key',
      'js.privateKey': 'Private key',
      'js.hmacSecretDefault': 'HMAC secret',
      'js.rsaKeyDefault': 'RSA key',
      'js.ecKeyDefault': 'EC key',
      'js.generating': 'Generating…',
      'js.keyGenerated': 'Key generated',
      'js.generationFailed': 'Generation failed: {message}',
      'js.importing': 'Importing…',
      'js.importedKeyName': 'Imported key',
      'js.keyImported': 'Key imported',
      'js.importFailed': 'Import failed: {message}',
      'js.unsupportedKeyType': 'Unsupported key type {kty}',
      'js.unsupportedEcPrivateKey': 'Unsupported EC private key',
      'js.pasteKeyFirst': 'Paste a key or secret first',
      'js.invalidJwkJson': 'Invalid JWK JSON',
      'js.notJwk': 'Not a JWK (missing kty)',
      'js.unsupportedJwkKty': 'Unsupported JWK kty: {kty}',
      'js.use': 'Use',
      'js.signatureValidShort': 'Signature valid',
      'js.signatureInvalidShort': 'Signature invalid',
      'js.expired': 'Expired',
      'js.notYetValid': 'Not yet valid',
      'js.autoFetchTitleForKid': 'Fetch signing key for kid {kid} from the STS endpoints',
      'js.relativeFuture': 'in {value} {unit}',
      'js.relativePast': '{value} {unit} ago',
      'time.day': 'day',
      'time.dayPlural': 'days',
      'time.hour': 'hour',
      'time.hourPlural': 'hours',
      'time.minute': 'minute',
      'time.minutePlural': 'minutes',
      'time.second': 'second',
      'time.secondPlural': 'seconds',

      /* lib/jwt.js */
      'jwt.noToken': 'No token provided.',
      'jwt.invalidSegments': 'Not a valid JWT: expected 2 or 3 segments separated by dots.',
      'jwt.invalidHeaderEncoding': 'Invalid header encoding: not valid base64url.',
      'jwt.invalidPayloadEncoding': 'Invalid payload encoding: not valid base64url.',
      'jwt.invalidHeader': 'Invalid header: {error}',
      'jwt.invalidPayload': 'Invalid payload: {error}',
      'jwt.unknownEcCurve': 'Unknown EC curve for this key.',
      'jwt.unsupportedKeyFormat': 'Unsupported key format ("{label}"). Use a PEM key.',
      'jwt.privateKeyVerify': 'A private key cannot be used to verify. Provide the public key.',
      'jwt.publicKeySign': 'A public key cannot be used to sign. Provide the private key.',
      'jwt.unsupportedAlg': 'Unsupported algorithm: {alg}',
      'jwt.unsupportedFamily': 'Unsupported algorithm family.',
      'jwt.verifyUnsupportedAlg': 'Unsupported or missing "alg" in header.',
      'jwt.algNoneValid': 'Token is unsigned (alg=none).',
      'jwt.algNoneInvalid': 'alg=none token must have an empty signature.',
      'jwt.noSignature': 'Token has no signature to verify.',
      'jwt.provideKey': 'Provide a secret or key to verify.',
      'jwt.hmacExpectsSecret': 'HMAC algorithms expect a text secret, not a PEM key.',
      'jwt.expectsPem': 'This algorithm expects a PEM public key.',
      'jwt.signatureValid': 'Signature is valid.',
      'jwt.signatureInvalid': 'Signature is invalid.',
      'jwt.invalidPublicKey': 'invalid public key (could not parse the PEM/DER data)',
      'jwt.verificationError': 'Verification error: {detail}',
      'jwt.unknownError': 'unknown error'
    },

    zh: {
      /* topbar */
      'app.tagline': '解码、编码并验证 JSON Web Token（JWT）',
      'topbar.about': '关于',
      'topbar.language': '语言',
      'theme.switchToLight': '切换到浅色主题',
      'theme.switchToDark': '切换到深色主题',
      'nav.decode': '解码',
      'nav.encode': '编码',
      'nav.verify': '验证',
      'nav.sts': 'STS',
      'nav.keys': '密钥',
      'nav.history': '历史',
      'common.close': '关闭',
      'common.copy': '复制',
      'common.refresh': '刷新',

      /* decode */
      'decode.encodedToken': '编码后的 Token',
      'decode.sample': '示例',
      'decode.clear': '清空',
      'decode.paste': '粘贴',
      'decode.placeholder': '在此粘贴 JWT。它会在你的浏览器本地解码，不会发送到任何服务器。',
      'decode.header': '头部',
      'decode.claims': '声明说明',
      'decode.claimsTitle': '显示声明说明',
      'decode.copy': '复制',
      'decode.payload': '载荷',
      'decode.signature': '签名',

      /* encode */
      'encode.header': '头部',
      'encode.payload': '载荷',
      'encode.loadSample': '加载示例',
      'encode.signing': '签名',
      'encode.algorithm': '算法',
      'encode.secretKey': '密钥',
      'encode.keyPlaceholder': 'HS*：文本密钥。RS/PS/ES/EdDSA*：PEM 私钥。',
      'encode.run': '签名并生成',
      'encode.generatedToken': '生成的 Token',
      'encode.copy': '复制',

      /* verify */
      'verify.encodedToken': '编码后的 Token',
      'verify.useFromDecode': '使用解码页的 Token',
      'verify.paste': '粘贴',
      'verify.tokenPlaceholder': '粘贴要验证的 JWT。',
      'verify.header': '头部',
      'verify.copy': '复制',
      'verify.secretPublicKey': '密钥 / 公钥',
      'verify.autoFetch': '自动获取',
      'verify.autoFetchTitle': '根据此 Token 的 kid 从 STS 自动获取签名密钥',
      'verify.fromSts': '从 STS 选择',
      'verify.keyPlaceholder': 'HS*：文本密钥。RS/PS/ES/EdDSA*：PEM 公钥。',
      'verify.run': '验证签名',
      'verify.result': '结果',

      /* history */
      'history.recent': '最近 Token',
      'history.searchPlaceholder': '搜索 Token…',
      'history.export': '导出',
      'history.deleteAll': '全部删除',

      /* sts */
      'sts.title': 'STS 端点',
      'sts.addEndpoint': '添加端点',
      'sts.hint': '用于安全令牌服务（STS）的 OpenID Connect 发现文档（.well-known/openid-configuration）。展开端点以查看其元数据和签名密钥。',

      /* keys */
      'keys.title': '密钥管理',
      'keys.import': '导入',
      'keys.generate': '生成',
      'keys.hint': '生成或导入用于签名（编码）和验证（验证）的密钥。密钥仅存储在本地浏览器中。',

      /* about */
      'about.title': '关于',
      'about.desc': '解码、编码并验证 JSON Web Token（JWT）。',

      /* sts modal */
      'stsModal.title': '添加 STS 端点',
      'stsModal.tenant': '租户',
      'stsModal.tenantLabel': '租户 ID 或域名',
      'stsModal.custom': '自定义',
      'stsModal.baseUrl': '基础 URL',
      'stsModal.baseUrlPlaceholder': 'https://login.example.com',
      'stsModal.placeholderCommon': 'common',
      'stsModal.baseUrlHint': '将自动追加 .well-known/openid-configuration。',
      'stsModal.cancel': '取消',
      'stsModal.add': '添加',

      /* keys modal */
      'keysModal.title': '来自 STS 的签名密钥',
      'keysModal.endpoint': 'STS 端点',
      'keysModal.prev': '上一页密钥',
      'keysModal.next': '下一页密钥',

      /* keygen modal */
      'keygen.title': '生成密钥',
      'keygen.name': '名称',
      'keygen.namePlaceholder': '我的签名密钥',
      'keygen.size': '长度 / 曲线',
      'keygen.cancel': '取消',
      'keygen.generate': '生成',

      /* keyimport modal */
      'keyimport.title': '导入密钥',
      'keyimport.name': '名称',
      'keyimport.namePlaceholder': '导入的密钥',
      'keyimport.algorithm': '算法',
      'keyimport.dataLabel': 'PEM、JWK 或 HMAC 密钥',
      'keyimport.dataPlaceholder': '-----BEGIN PUBLIC KEY----- ...\n或 JWK：{"kty":"RSA",...}\n或纯文本 HMAC 密钥',
      'keyimport.cancel': '取消',
      'keyimport.import': '导入',

      /* dynamic JS strings */
      'js.noKid': '（无 kid）',
      'js.copied': '已复制到剪贴板',
      'js.copyFailed': '复制失败',
      'js.nothingToCopy': '没有可复制的内容',
      'js.emptyArray': '（空数组）',
      'js.none': '（无）',
      'js.unableUseKey': '无法使用密钥：{message}',
      'js.keyLoadedForKid': '已加载 kid 为 {kid} 的密钥',
      'js.pasteValidTokenFirst': '请先粘贴有效的 Token',
      'js.tokenNoKid': '此 Token 的头部没有 kid',
      'js.noStsEndpoints': '未配置 STS 端点',
      'js.lookingUpKid': '正在查找 kid {kid}…',
      'js.kidNotFound': '在已配置的 STS 中未找到该 kid 对应的签名密钥',
      'js.validStructurePresent': 'JWT 结构有效。签名存在。已在本地解码。',
      'js.validStructureMissing': 'JWT 结构有效。签名缺失。已在本地解码。',
      'js.tokenExpired': 'Token 已过期（{time}）。',
      'js.tokenNotYetValid': 'Token 尚未生效（nbf 在未来）。',
      'js.clipboardDenied': '剪贴板访问被拒绝',
      'js.clipboardEmpty': '剪贴板为空',
      'js.headerJsonError': '头部 JSON 错误：{message}',
      'js.payloadJsonError': '载荷 JSON 错误：{message}',
      'js.provideKeyFor': '请为 {alg} 提供密钥。',
      'js.tokenGenerated': '已使用 {alg} 生成 Token。',
      'js.signingFailed': '签名失败：{message}',
      'js.noTokenInDecode': '解码页没有 Token',
      'js.pasteTokenToVerify': '请粘贴要验证的 Token。',
      'js.verifying': '正在验证…',
      'js.signatureValid': '✓ 签名有效。',
      'js.signatureInvalid': '✗ 签名无效。',
      'js.noTokensYet': '还没有 Token。解码和生成的 Token 会显示在这里。',
      'js.noMatchingTokens': '没有匹配的 Token。',
      'js.pinned': '已置顶',
      'js.today': '今天',
      'js.yesterday': '昨天',
      'js.pin': '置顶',
      'js.unpin': '取消置顶',
      'js.load': '加载',
      'js.delete': '删除',
      'js.tokenDeleted': 'Token 已删除',
      'js.allTokensDeleted': '已删除所有 Token',
      'js.nothingToExport': '没有可导出的内容',
      'js.historyExported': '历史记录已导出',
      'js.noStsEndpointsAdd': '暂无 STS 端点。请在上方添加。',
      'js.loading': '加载中…',
      'js.urls': 'URL',
      'js.noUrlFields': '没有 URL 字段。',
      'js.signingKeys': '签名密钥',
      'js.loadingSigningKeys': '正在加载签名密钥…',
      'js.noJwksUri': '发现文档中没有 jwks_uri。',
      'js.noJwksUriError': '发现文档中没有 jwks_uri',
      'js.rawMetadata': '原始元数据',
      'js.expand': '展开',
      'js.collapse': '收起',
      'js.openInBrowser': '在浏览器中打开',
      'js.failedToLoad': '加载失败：{message}',
      'js.cachedAt': '缓存于 {time} {offset}',
      'js.noKeysFound': '未找到密钥。',
      'js.failedToLoadKeys': '加载密钥失败：{message}',
      'js.pleaseValidValue': '请输入有效的值',
      'js.pleaseValidUrl': '请输入有效的 URL',
      'js.noStsConfigured': '未配置 STS 端点。请在 STS 标签页中添加。',
      'js.noSigningKeysFound': '未找到签名密钥',
      'js.keysFrom': '来自 {issuer} 的 {count} 个密钥',
      'js.keyLoadedIntoVerifyField': '密钥已加载到 密钥 / 公钥',
      'js.keyLoadedIntoEncode': '密钥已加载到编码页',
      'js.keyLoadedIntoVerify': '密钥已加载到验证页',
      'js.keyDeleted': '密钥已删除',
      'js.noKeysYet': '还没有密钥。请在上方生成或导入。',
      'js.secret': '密钥',
      'js.publicKey': '公钥',
      'js.privateKey': '私钥',
      'js.hmacSecretDefault': 'HMAC 密钥',
      'js.rsaKeyDefault': 'RSA 密钥',
      'js.ecKeyDefault': 'EC 密钥',
      'js.generating': '正在生成…',
      'js.keyGenerated': '密钥已生成',
      'js.generationFailed': '生成失败：{message}',
      'js.importing': '正在导入…',
      'js.importedKeyName': '导入的密钥',
      'js.keyImported': '密钥已导入',
      'js.importFailed': '导入失败：{message}',
      'js.unsupportedKeyType': '不支持的密钥类型 {kty}',
      'js.unsupportedEcPrivateKey': '不支持的 EC 私钥',
      'js.pasteKeyFirst': '请先粘贴密钥',
      'js.invalidJwkJson': '无效的 JWK JSON',
      'js.notJwk': '不是 JWK（缺少 kty）',
      'js.unsupportedJwkKty': '不支持的 JWK kty：{kty}',
      'js.use': '使用',
      'js.signatureValidShort': '签名有效',
      'js.signatureInvalidShort': '签名无效',
      'js.expired': '已过期',
      'js.notYetValid': '尚未生效',
      'js.autoFetchTitleForKid': '从 STS 端点获取 kid 为 {kid} 的签名密钥',
      'js.relativeFuture': '{value} {unit}后',
      'js.relativePast': '{value} {unit}前',
      'time.day': '天',
      'time.dayPlural': '天',
      'time.hour': '小时',
      'time.hourPlural': '小时',
      'time.minute': '分钟',
      'time.minutePlural': '分钟',
      'time.second': '秒',
      'time.secondPlural': '秒',

      /* lib/jwt.js */
      'jwt.noToken': '未提供 Token。',
      'jwt.invalidSegments': '不是有效的 JWT：应为以点分隔的 2 或 3 段。',
      'jwt.invalidHeaderEncoding': '头部编码无效：不是有效的 base64url。',
      'jwt.invalidPayloadEncoding': '载荷编码无效：不是有效的 base64url。',
      'jwt.invalidHeader': '无效的头部：{error}',
      'jwt.invalidPayload': '无效的载荷：{error}',
      'jwt.unknownEcCurve': '无法识别该密钥的 EC 曲线。',
      'jwt.unsupportedKeyFormat': '不支持的密钥格式（"{label}"）。请使用 PEM 密钥。',
      'jwt.privateKeyVerify': '不能使用私钥进行验证，请提供公钥。',
      'jwt.publicKeySign': '不能使用公钥进行签名，请提供私钥。',
      'jwt.unsupportedAlg': '不支持的算法：{alg}',
      'jwt.unsupportedFamily': '不支持的算法族。',
      'jwt.verifyUnsupportedAlg': '头部中的 "alg" 不受支持或缺失。',
      'jwt.algNoneValid': 'Token 未签名（alg=none）。',
      'jwt.algNoneInvalid': 'alg=none 的 Token 签名必须为空。',
      'jwt.noSignature': 'Token 没有可验证的签名。',
      'jwt.provideKey': '请提供用于验证的密钥。',
      'jwt.hmacExpectsSecret': 'HMAC 算法需要文本密钥，而不是 PEM 密钥。',
      'jwt.expectsPem': '此算法需要 PEM 公钥。',
      'jwt.signatureValid': '签名有效。',
      'jwt.signatureInvalid': '签名无效。',
      'jwt.invalidPublicKey': '无效的公钥（无法解析 PEM/DER 数据）',
      'jwt.verificationError': '验证错误：{detail}',
      'jwt.unknownError': '未知错误'
    }
  };

  function normalize(lang) {
    return String(lang || '').toLowerCase().indexOf('zh') === 0 ? 'zh' : 'en';
  }

  function browserLang() {
    // Prefer the browser UI language exposed by the extension API,
    // then fall back to the standard navigator language.
    try {
      if (global.chrome && global.chrome.i18n && global.chrome.i18n.getUILanguage) {
        var ui = global.chrome.i18n.getUILanguage();
        if (ui) return ui;
      }
    } catch (e) { /* ignore */ }
    return (global.navigator && (global.navigator.language || (global.navigator.languages && global.navigator.languages[0]))) || 'en';
  }

  function detectLang() {
    var saved = null;
    try { saved = localStorage.getItem(STORAGE_KEY); } catch (e) { /* ignore */ }
    if (saved === 'en' || saved === 'zh') return saved;
    return normalize(browserLang());
  }

  let current = detectLang();

  function t(key, vars) {
    var table = DICT[current] || DICT.en;
    var text = table[key];
    if (text === undefined) text = DICT.en[key];
    if (text === undefined) text = key;
    if (vars) {
      Object.keys(vars).forEach(function (name) {
        text = text.replace(new RegExp('\\{' + name + '\\}', 'g'), String(vars[name]));
      });
    }
    return text;
  }

  function getLang() {
    return current;
  }

  function updateLangUi() {
    var toggle = document.getElementById('lang-toggle');
    if (toggle) toggle.setAttribute('data-lang-active', current);
    document.querySelectorAll('.lang-item[data-lang]').forEach(function (btn) {
      var active = btn.getAttribute('data-lang') === current;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-checked', String(active));
    });
  }

  function apply(root) {
    root = root || document;
    document.documentElement.setAttribute('lang', HTML_LANG[current]);
    root.querySelectorAll('[data-i18n]').forEach(function (el) {
      el.textContent = t(el.getAttribute('data-i18n'));
    });
    root.querySelectorAll('[data-i18n-placeholder]').forEach(function (el) {
      el.setAttribute('placeholder', t(el.getAttribute('data-i18n-placeholder')));
    });
    root.querySelectorAll('[data-i18n-title]').forEach(function (el) {
      el.setAttribute('title', t(el.getAttribute('data-i18n-title')));
    });
    root.querySelectorAll('[data-i18n-aria-label]').forEach(function (el) {
      el.setAttribute('aria-label', t(el.getAttribute('data-i18n-aria-label')));
    });
    updateLangUi();
  }

  function setLang(lang) {
    var next = normalize(lang);
    var changed = next !== current;
    current = next;
    try { localStorage.setItem(STORAGE_KEY, current); } catch (e) { /* ignore */ }
    apply();
    if (changed) {
      document.dispatchEvent(new CustomEvent('jwt-lang-change', { detail: { lang: current } }));
    }
  }

  function setupLangMenu() {
    var toggle = document.getElementById('lang-toggle');
    var menu = document.getElementById('lang-menu');
    if (!toggle || !menu) return;
    var close = function () {
      menu.classList.add('is-hidden');
      toggle.setAttribute('aria-expanded', 'false');
    };
    var open = function () {
      menu.classList.remove('is-hidden');
      toggle.setAttribute('aria-expanded', 'true');
    };
    toggle.addEventListener('click', function (e) {
      e.stopPropagation();
      if (menu.classList.contains('is-hidden')) open(); else close();
    });
    menu.querySelectorAll('[data-lang]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        setLang(btn.getAttribute('data-lang'));
        close();
      });
    });
    document.addEventListener('click', function (e) {
      if (!menu.classList.contains('is-hidden') && !e.target.closest('#lang-switch')) close();
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') close();
    });
  }

  function onReady() {
    apply();
    setupLangMenu();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', onReady);
  } else {
    onReady();
  }

  global.I18N = {
    t: t,
    apply: apply,
    getLang: getLang,
    setLang: setLang,
    normalize: normalize
  };
})(window);
