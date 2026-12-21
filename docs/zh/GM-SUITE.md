# 国密套件

商用密码应用安全性评估（**密评**）要求完整性与不可否认性建立在国家商用密码算法之上，并明确了两条途径：对存储数据做 **SM3-SM2 签名**，或保存 **HMAC-SM3** 值。BLAKE3 与 Ed25519 都不在其中。

也就是说，用默认套件封存的证据链本身是可靠的，但它是一份密评**不能采纳**的证据。国密套件就是为此存在的。

## 两个套件

一条链的 `algorithm` 字段说明它由哪一对算法写成：

| `algorithm` | MAC（链接环节） | 签名（第三方验证） |
|---|---|---|
| `blake3-keyed` | 带密钥的 BLAKE3 | Ed25519 |
| `hmac-sm3` | HMAC-SM3 | SM2（内部使用 SM3） |

## 启用

```bash
litatoli keygen --suite gm     # 生成 SM2 私钥与 HMAC-SM3 密钥
export LITATOLI_SUITE=gm       # 此后所有命令都用这一套
```

两个密钥的位置与环境变量：

| 密钥 | 环境变量（十六进制） | 指定文件的环境变量 | 默认文件 |
|---|---|---|---|
| SM2 私钥（32 字节标量） | `LITATOLI_SM2_KEY` | `LITATOLI_SM2_KEY_FILE` | `~/.config/litatoli/sm2.key` |
| HMAC-SM3 密钥（32 字节） | `LITATOLI_SM3_KEY` | `LITATOLI_SM3_KEY_FILE` | `~/.config/litatoli/sm3.key` |

环境变量优先于文件。两者都**不会自动生成**：自动生成的密钥无从轮换，也无从分发。

要交给审计人员钉住的 SM2 公钥（SEC1 未压缩格式，130 个十六进制字符），在 `LITATOLI_SUITE=gm` 下运行 `litatoli export-pubkey`（或 `litatoli export-pubkey --suite gm`）即可输出。它与 `keygen --suite gm` 输出中的 `public_key` 相同，也是每条记录中的 `sm2_pubkey`；验证时以 `verify-chain --expected-pubkey` 传入。

`LITATOLI_SUITE` 只接受 `default` 与 `gm`。写错的值会被拒绝，而不是回退到默认——一个拼写错误不应该悄悄写出一条审计人员无法采纳的链。

`run` 与 `attest` 只需要这两个密钥，不需要默认套件的任何密钥；其结果中的 MAC 写在 `sm3_signature` 字段，不带 `blake3_signature`。

在生产或预发环境（`ENVIRONMENT=production` 或 `staging`）中，凡是要签名或计算 MAC 的命令，启动检查都要求显式配置且可用的 HMAC-SM3 密钥（`LITATOLI_SM3_KEY` 或 `LITATOLI_SM3_KEY_FILE`），不要求 BLAKE3 密钥。密钥缺失或无效时，这类命令以退出码 2 结束，不会被执行。只做验证的命令（`verify-chain`、`verify-ed25519`、`registry-verify` 等）与 `keygen` 不受此检查限制。完整列表见 [REFERENCE](../REFERENCE.md#the-production-guard)。

`check-proof` 与 `evaluate-hypothesis` 同样读取国密套件的日志：其中已通过的证明命令，与默认套件中的一样有效。

**验证不需要任何开关。** `verify-chain` 读每条记录自己的 `algorithm`，用对应的算法校验，并在报告的 `suite` 字段里说明是哪一套。

## 记录里的字段

一条国密记录只带本套件的字段，不带另一套的：

```json
{"seq": 1, "timestamp": "2026-09-20T13:05:11Z", "evidence_type": "command_run",
 "payload": {…}, "algorithm": "hmac-sm3", "key_id": "6c4e15449270d348",
 "sm3_signature": "…", "sm2_signature": "…", "sm2_pubkey": "04…"}
```

默认套件的记录则带 `blake3_signature` 与 `ed25519_signature` / `ed25519_pubkey`，不带上面三个。这样，只认识一套的读取程序会发现字段**不存在**，而不是拿到一个自己没预料到的算法产出的值。

**一条链自始至终只用一个套件。** 每条记录的 `prev_hash` 是前一条记录的 MAC，而一条链在同一处不能有两个环节。用另一套去打开一条已有的链会被拒绝，而不是续上一个接不上的环节：报告为 `suite mismatch`，并指出写这条链的套件，以及打开它所需的 `LITATOLI_SUITE` 值——而不是“签名无效”，因为链本身没有任何问题。

同理，一条同时带两个 MAC 的记录会被拒绝（`mac_ambiguous`）：它可以在任一套件下通过验证，链接到哪一个则取决于读取者的偏好。一条两个都没有的记录同样被拒绝（`mac_absent`）。

## 独立验证

签名覆盖的是一个**字段顺序固定**的紧凑 JSON 对象的 UTF-8 字节，完整定义见英文的 [Evidence format](../FORMAT.md)。国密记录的形态是：

```
{"seq":<u64>,"prev_hash":<null|string>,"timestamp":<string>,
 "evidence_type":<string>,"payload":<value>,"key_id":<string>,
 "algorithm":"hmac-sm3","sm2_alg":"sm2-sm3","sm2_pubkey":<string>,
 "run_id":<string>,"sig_version":2}
```

`payload` 的对象键**递归排序**，分隔符紧凑（`,` 与 `:`，无空格），非 ASCII 字符不转义。`run_id` 只在记录带有它时出现。HMAC-SM3 签的就是这个对象；SM2 签名（`sig_version: 2`）签的是 `"litatoli:entry-signature:2\n"` ‖ 该对象 ‖ `"\n"` ‖ MAC，见 [Evidence format](../FORMAT.md) §2.1。

### 用户标识：一个必须公开的常量

SM2 不是只对消息签名，而是对 `Z ‖ M` 签名，其中

```
Z = SM3(ENTL ‖ ID ‖ a ‖ b ‖ Gx ‖ Gy ‖ Px ‖ Py)
```

`ID` 是用户标识，**无法**从签名中反推。用错的验证方会把一份真实的签名判为伪造。

Litatoli 使用 GM/T 0003-2012 的默认值：

```
1234567812345678
```

### 用 OpenSSL 3 验证

```bash
openssl pkeyutl -verify -rawin -digest sm3 \
  -pkeyopt distid:1234567812345678 \
  -pubin -inkey pub.pem -sigfile sig.der -in payload.json
```

!!! warning "`openssl dgst -sm3 -verify` 不是同一个检查"
    对同一把 SM2 密钥，`openssl dgst -sm3 -sign` / `-verify` 走的是 **ECDSA over SM3**，与 SM2DSA 是两套不同的签名方程：`r` 与 `s` 的算法都不一样，两边的验证器互不接受对方的输出。用错这条命令，每一份真实的 SM2 签名都会被判为伪造。

签名以 `r ‖ s` 的原始形式存放，共 64 字节、128 个十六进制字符；上面的 OpenSSL 命令需要 DER 形式，两者之间需要转换。公钥是 SEC1 未压缩格式（`04 ‖ X ‖ Y`，130 个十六进制字符）。

## 这份文档不声称什么

Litatoli 实现了公开规范所描述的算法与用法，并将每一个常量锁定在一个独立实现（OpenSSL 3）上，SM3 的两组测试向量同时取自 GM/T 0004-2012。

**这不构成密评结论。** 你的系统能否通过评估，由具备资质的评估机构判定，取决于整个系统而不只是这一个工具。这里提供的是它需要的材料。
