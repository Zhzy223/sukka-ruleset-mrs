# Sukka Ruleset 白名单镜像与 mihomo MRS 构建

> **上游来源与声明**
>
> 本仓库的全部规则数据均来自由 [Sukka](https://skk.moe) 搜集、整理和维护的 **Sukka Ruleset**：
>
> - 源仓库：<https://github.com/SukkaW/Surge>
> - 同步镜像：<https://github.com/SukkaLab/ruleset.skk.moe>
> - 官方站点：<https://ruleset.skk.moe>
>
> 本仓库是依照 Sukka 的镜像说明“从 Git 仓库同步更新”建立的**非官方个人镜像与 `.mrs` 二进制构建**，仅提供纯直连白名单子集，不能替代官方来源，也不提供任何担保。上游原始文件、完整规则及使用说明请访问上述官方来源。

## 规则文件与订阅地址

GitHub Pages 基础地址：

```text
https://zhzy223.github.io/sukka-ruleset-mrs
```

### mihomo / FlClash

共 8 份文件：3 份 `.mrs` 和 5 份 `.txt`。

| 文件 | `behavior` | `format` | 内容 |
| --- | --- | --- | --- |
| [`mihomo/domainset/apple_cdn.mrs`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/domainset/apple_cdn.mrs) | `domain` | `mrs` | Apple CDN |
| [`mihomo/non_ip/lan.txt`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/lan.txt) | `classical` | `text` | LAN |
| [`mihomo/non_ip/apple_cn.txt`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/apple_cn.txt) | `classical` | `text` | Apple China Special Domains |
| [`mihomo/non_ip/domestic.txt`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/domestic.txt) | `classical` | `text` | Domestic Domains |
| [`mihomo/ip/lan.txt`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/lan.txt) | `classical` | `text` | LAN IP |
| [`mihomo/ip/domestic.txt`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/domestic.txt) | `classical` | `text` | Mainland China Supplement CIDR |
| [`mihomo/ip/china_ip.mrs`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/china_ip.mrs) | `ipcidr` | `mrs` | Mainland China IPv4 CIDR |
| [`mihomo/ip/china_ip_ipv6.mrs`](https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/china_ip_ipv6.mrs) | `ipcidr` | `mrs` | Mainland China IPv6 CIDR |

### Shadowrocket

共 4 份原生列表，均为纯直连白名单，不含广告规则。

| 文件 | 类型 | 内容 |
| --- | --- | --- |
| [`sr/domainset/apple_cdn.conf`](https://zhzy223.github.io/sukka-ruleset-mrs/sr/domainset/apple_cdn.conf) | `DOMAIN-SET` | Apple CDN |
| [`sr/non_ip/lan.conf`](https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/lan.conf) | `RULE-SET` | LAN |
| [`sr/non_ip/apple_cn.conf`](https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/apple_cn.conf) | `RULE-SET` | Apple China Special Domains |
| [`sr/non_ip/domestic.conf`](https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/domestic.conf) | `RULE-SET` | Domestic Domains |

### 校验清单

[`manifest.json`](https://zhzy223.github.io/sukka-ruleset-mrs/manifest.json) 记录上游 commit SHA、构建脚本摘要、mihomo 版本、各文件条数、字节数、许可与 SHA-256，可用于核对发布内容。

## 配置示例与规则顺序

**必须严格按照 `domainset` → `non_ip` → `ip` 的顺序排列规则。** 所有域名及非 IP 规则必须位于任何 IP、GEOIP 规则之前，包括自行添加的 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD` 规则。将 IP 类规则提前会触发原本可以避免的 DNS 查询，使设备面临 DNS 污染风险。

以下示例展示了白名单分流用法：命中白名单直连（`DIRECT`），未命中走默认代理组（`[PROXY]` 请替换为实际策略名）。

### mihomo / FlClash

```yaml
rule-providers:
  apple_cdn:
    type: http
    behavior: domain
    format: mrs
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/domainset/apple_cdn.mrs
    path: ./ruleset/apple_cdn.mrs
    interval: 14400
  lan:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/lan.txt
    path: ./ruleset/lan.txt
    interval: 14400
  apple_cn:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/apple_cn.txt
    path: ./ruleset/apple_cn.txt
    interval: 14400
  domestic:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/non_ip/domestic.txt
    path: ./ruleset/domestic.txt
    interval: 14400
  lan_ip:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/lan.txt
    path: ./ruleset/lan_ip.txt
    interval: 14400
  domestic_ip:
    type: http
    behavior: classical
    format: text
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/domestic.txt
    path: ./ruleset/domestic_ip.txt
    interval: 14400
  china_ip:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/china_ip.mrs
    path: ./ruleset/china_ip.mrs
    interval: 14400
  china_ip_ipv6:
    type: http
    behavior: ipcidr
    format: mrs
    url: https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/ip/china_ip_ipv6.mrs
    path: ./ruleset/china_ip_ipv6.mrs
    interval: 14400

rules:
  # domainset
  - RULE-SET,apple_cdn,DIRECT
  # non_ip
  - RULE-SET,lan,DIRECT
  - RULE-SET,apple_cn,DIRECT
  - RULE-SET,domestic,DIRECT
  - DOMAIN-SUFFIX,cn,DIRECT
  # ip（务必位于 domainset 与 non_ip 之后）
  - RULE-SET,lan_ip,DIRECT,no-resolve
  - RULE-SET,domestic_ip,DIRECT,no-resolve
  - RULE-SET,china_ip,DIRECT,no-resolve
  - RULE-SET,china_ip_ipv6,DIRECT,no-resolve
  - MATCH,[PROXY]
```

### Shadowrocket

```ini
[Rule]
DOMAIN-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/domainset/apple_cdn.conf,DIRECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/lan.conf,DIRECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/apple_cn.conf,DIRECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/domestic.conf,DIRECT
DOMAIN-SUFFIX,cn,DIRECT
GEOIP,CN,DIRECT,no-resolve
FINAL,[PROXY]
```

## 同步、构建与发布校验

- GitHub Actions 按 UTC 计划 `15 */4 * * *` 每 4 小时从 <https://github.com/SukkaLab/ruleset.skk.moe> 同步，不向 `ruleset.skk.moe` 增加请求负载。
- 发布前检查 Sukka 文件头、`# Size` 条数、`# EOF #` 结束标记、规则语法、双客户端规则一致性，以及零 `REJECT` 规则。
- 移动端列表执行 20 KB–50 KB 的大小限制检查。
- `.mrs` 由固定版本 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) `v1.19.35` 编译，转换程序先通过 SHA-256 校验。
- 每个 `.mrs` 在发布前均须通过解码往返校验，确认解码结果与输入规则完全等价。
- 任一检查失败都会中止部署，GitHub Pages 继续保留上一次成功发布的版本。

## 许可与第三方归属

详细许可和归属见 [`LICENSE`](LICENSE) 与 [`NOTICE`](NOTICE)。

- 本仓库构建脚本，以及除 `china_ip` / `china_ip_ipv6` 外的全部规则文件，采用 **AGPL-3.0**，与上游 `SukkaW/Surge` 一致。
- `mihomo/ip/china_ip.mrs` 与 `mihomo/ip/china_ip_ipv6.mrs` 采用 **CC BY-SA 2.0**，分别派生自 Sukka Ruleset 的 `Clash/ip/china_ip.txt` 与 `Clash/ip/china_ip_ipv6.txt`。其上游数据来源包括 <https://chnroutes2.cdn.skk.moe/chnroutes.txt> 和 <https://github.com/gaoyifan/china-operator-ip>。
- CI 使用的转换程序 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 采用 **GPL-3.0**。
