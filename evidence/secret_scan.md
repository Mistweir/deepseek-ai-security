# 敏感信息与凭据扫描

共命中 **2** 条（文件名/内容模式），均为 `dsh-libreoffice-kit` 的**测试夹具**（用于验证密钥检测逻辑），不是真实凭据；详见下表。

| 仓库 | 文件 | 类型 | 行 | 证据 |
|---|---|---|---:|---|
| dsh-libreoffice-kit | `test/publication-privacy.test.mjs` | secret-pattern | 36 | `assert.doesNotThrow(() => auditBytes(Buffer.from('-----BEGIN PRIVATE KEY-----\0-----END PRIVATE KEY-----'), 'library', o` |
| dsh-libreoffice-kit | `test/publication-privacy.test.mjs` | secret-pattern | 37 | `assert.throws(() => auditBytes(Buffer.from(`-----BEGIN PRIVATE KEY-----\n${'A'.repeat(64)}\n-----END PRIVATE KEY-----`),` |