# Sukka Ruleset 完整镜像与 mihomo MRS 构建

> **上游来源与声明**
>
> 本镜像的全部规则数据来自由 [Sukka](https://skk.moe) 搜集、整理和维护的 **Sukka Ruleset**：
>
> - 源仓库：<https://github.com/SukkaW/Surge>
> - 同步镜像：<https://github.com/SukkaLab/ruleset.skk.moe>
> - 官方站点：<https://ruleset.skk.moe>
>
> 本仓库是依照 Sukka 的镜像说明，从 `SukkaLab/ruleset.skk.moe` 同步的**非官方完整镜像与 mihomo `.mrs` 二进制构建**，不提供任何担保。上游原始文件与使用说明请访问上述官方来源。

## 镜像范围与订阅地址

本站发布 **135 份活跃规则文件**：68 份 mihomo 文件（12 份 `.mrs` 与 56 份 `.txt`），以及 67 份 Shadowrocket / Surge `sr/` `.conf` 文件。

GitHub Pages 基础地址：

```text
https://zhzy223.github.io/sukka-ruleset-mrs
```

### mihomo `.mrs` 二进制规则（12 份）

- `mihomo/domainset/` 下全部 10 份活跃规则：`apple_cdn`、`cdn`、`clash_fake_ip_filter`、`download`、`game-download`、`icloud_private_relay`、`reject`、`reject_extra`、`reject_phishing`、`speedtest`，文件名均以 `.mrs` 结尾，使用 `behavior: domain, format: mrs`。
- `mihomo/ip/china_ip.mrs` 与 `mihomo/ip/china_ip_ipv6.mrs`，使用 `behavior: ipcidr, format: mrs`。

例如，`apple_cdn` 的订阅地址为：

```text
https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/domainset/apple_cdn.mrs
```

### mihomo `.txt` classical 规则（56 份）

包含全部活跃 `mihomo/non_ip/*.txt`，以及 `mihomo/ip/*.txt` 中除 `china_ip*` 外的文件。所有文件使用 `behavior: classical, format: text`，原文保留上游许可头与水印。

### Shadowrocket / Surge `.conf` 原生列表（67 份）

包含全部活跃 `sr/domainset/*.conf`（`DOMAIN-SET`）、`sr/non_ip/*.conf` 与 `sr/ip/*.conf`（`RULE-SET`），原文保留上游许可头与水印。

### 文件清单与弃用项

上游 3 份标注 `Deprecated` 的空占位文件 `domainset/reject_sukka`、`non_ip/apple_cdn`、`non_ip/global_plus` 不发布，已记录在 `manifest.json` 的 `skipped_deprecated` 中。

完整文件清单、条数、字节数、许可与 SHA-256 见[页面索引](https://zhzy223.github.io/sukka-ruleset-mrs/)与 [`manifest.json`](https://zhzy223.github.io/sukka-ruleset-mrs/manifest.json)。

## 配置示例与注意事项

### 规则顺序

**必须严格按照 `domainset` → `non_ip` → `ip` 的顺序排列规则。** 所有域名及非 IP 规则必须位于任何 IP、GEOIP 规则之前，包括自行添加的 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD` 规则。将 IP 类规则提前会触发原本可以避免的 DNS 查询，使设备面临 DNS 污染风险。

### 广告规则与内存

根据 SukkaW 上游 README，`reject`、`reject_extra` 与 `reject_phishing` 合计超过 64 万个域名。即使使用 `.mrs` 格式，在移动设备上启用 `reject_extra` 前也应评估客户端内存占用。已经使用独立 AdGuard 时，可以省略全部 `reject*` 规则组。

### IP-ASN 数据

`mihomo/ip/ai.txt` 包含 `IP-ASN` 规则。mihomo 首次加载该规则时需要 `ASN.mmdb`。

### mihomo 快速开始

以下示例依次使用域名拦截、非 IP 直连、IP 代理与中国大陆 IP 直连规则。请将 `[PROXY]` 替换为实际策略组名称；所有 IP 类规则均添加 `no-resolve`。

```yaml
rule-providers:
  reject:
    type: http
    behavior: domain
    format: mrs
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/domainset/reject.mrs
    path: ./ruleset/reject.mrs
    interval: 14400
  domestic:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/domestic.txt
    path: ./ruleset/domestic.txt
    interval: 14400
  ai_ip:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/ai.txt
    path: ./ruleset/ai_ip.txt
    interval: 14400
  china_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/china_ip.mrs
    path: ./ruleset/china_ip.mrs
    interval: 14400

rules:
  # domainset
  - RULE-SET,reject,REJECT
  # non_ip
  - RULE-SET,domestic,DIRECT
  - DOMAIN-SUFFIX,example.com,[PROXY]
  # ip（务必位于 domainset 与 non_ip 之后）
  - RULE-SET,ai_ip,[PROXY],no-resolve
  - RULE-SET,china_ip,DIRECT,no-resolve
  - MATCH,[PROXY]
```

### Shadowrocket 快速开始

将 `[PROXY]` 替换为实际策略名称，并保持 `DOMAIN-SET`、`RULE-SET` 非 IP 规则、IP 规则的先后顺序。

```ini
[Rule]
DOMAIN-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/domainset/reject.conf,REJECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/domestic.conf,DIRECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/ip/china_ip.conf,DIRECT
FINAL,[PROXY]
```

## 同步、构建与发布校验

- GitHub Actions 按 UTC 计划 `15 */4 * * *` 每 4 小时从 <https://github.com/SukkaLab/ruleset.skk.moe> 同步。
- 使用固定版本 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) `v1.19.35`，转换程序先通过 SHA-256 校验，再编译全部 12 份 `.mrs` 文件。
- 每份 `.mrs` 均须通过解码往返的集合等价检查，确认解码结果与输入规则集合完全一致。
- 全部 135 份文件通过文件头、大小与语法检查后，才会原子部署到 GitHub Pages；随后并行执行线上 SHA-256 冒烟校验。
- 任一检查失败都会中止部署，线上继续保留上一次成功发布的版本。

## 许可与第三方归属

详细许可和归属见 [`LICENSE`](LICENSE) 与 [`NOTICE`](NOTICE)。

- 本仓库构建脚本，以及除下列 4 份中国大陆 IP 文件外的全部规则文件，采用 **AGPL-3.0**，与上游 `SukkaW/Surge` 一致。
- `mihomo/ip/china_ip.mrs`、`mihomo/ip/china_ip_ipv6.mrs`、`sr/ip/china_ip.conf`、`sr/ip/china_ip_ipv6.conf` 采用 **CC BY-SA 2.0**。上游数据来源包括 <https://chnroutes2.cdn.skk.moe/chnroutes.txt> 与 <https://github.com/gaoyifan/china-operator-ip>。
- CI 使用的转换程序 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 采用 **GPL-3.0**。
