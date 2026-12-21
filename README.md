# Sukka Ruleset 的 Clash 与 List 镜像及 mihomo MRS 构建

> **上游来源与声明**
>
> 本镜像的全部规则数据来自由 [Sukka](https://skk.moe) 搜集、整理和维护的 **Sukka Ruleset**：
>
> - 源仓库：<https://github.com/SukkaW/Surge>
> - 同步镜像：<https://github.com/SukkaLab/ruleset.skk.moe>
> - 官方站点：<https://ruleset.skk.moe>
>
> 本非官方镜像同步上游 `Clash/` 和 `List/` 中 `domainset`、`non_ip`、`ip` 三层的活跃规则，不提供任何担保。其他格式与模块请访问上述官方来源。

## 镜像范围与订阅地址

本站发布上游活跃规则的 mihomo `.mrs` / `.txt` 版本，以及 Shadowrocket / Surge `sr/` `.conf` 版本。实际文件以页面索引和 `manifest.json` 为准，弃用占位文件不发布。

GitHub Pages 基础地址：

```text
https://zhzy223.github.io/sukka-ruleset-mrs
```

### mihomo `.mrs` 二进制规则

- `mihomo/domainset/` 下全部活跃规则：`apple_cdn`、`cdn`、`clash_fake_ip_filter`、`download`、`game-download`、`icloud_private_relay`、`reject`、`reject_extra`、`reject_phishing`、`speedtest`，文件名均以 `.mrs` 结尾，使用 `behavior: domain, format: mrs`。
- `mihomo/ip/china_ip.mrs` 与 `mihomo/ip/china_ip_ipv6.mrs`，使用 `behavior: ipcidr, format: mrs`。

例如，`apple_cdn` 的订阅地址为：

```text
https://zhzy223.github.io/sukka-ruleset-mrs/mihomo/domainset/apple_cdn.mrs
```

### mihomo `.txt` classical 规则

包含全部活跃 `mihomo/non_ip/*.txt`，以及 `mihomo/ip/*.txt` 中除 `china_ip*` 外的文件。所有文件使用 `behavior: classical, format: text`，原文保留上游许可头与水印。

### Shadowrocket / Surge `.conf` 原生列表

包含全部活跃 `sr/domainset/*.conf`（`DOMAIN-SET`）、`sr/non_ip/*.conf` 与 `sr/ip/*.conf`（`RULE-SET`），原文保留上游许可头与水印。

### 文件清单与弃用项

请用构建时的同一版 `build_rules.py` 执行 `verify`。脚本会核对自身 SHA-256、上游仓库和版本字段。手工指定上游提交时，请使用完整的 40 位小写提交哈希。

上游标注 `Deprecated` 的占位文件不会发布，目前涉及 `domainset/reject_sukka`、`non_ip/apple_cdn`、`non_ip/global_plus`。清单的 `skipped_deprecated` 列出全部跳过的路径。

完整文件清单、条数、字节数、许可与 SHA-256 见[页面索引](https://zhzy223.github.io/sukka-ruleset-mrs/)与 [`manifest.json`](https://zhzy223.github.io/sukka-ruleset-mrs/manifest.json)。

## 配置示例与注意事项

### 使用边界

本项目只同步、转换和发布规则，不维护客户端，也不替客户端判断分流策略。规则内容、分类和更新节奏由上游决定；`.mrs`、`IP-ASN` 及其他规则类型的支持情况取决于所用客户端、核心和版本。不同格式的文件不能混用，订阅配置中的 `behavior` 与 `format` 必须与本文说明一致。

规则会改变请求的代理、直连或拦截结果。先核对页面索引中的文件清单，再在测试配置中验证；不要在未检查规则内容和顺序的情况下直接替换重要设备的现有配置。

### 规则顺序

**必须严格按照 `domainset` → `non_ip` → `ip` 的顺序排列规则。** 所有域名及非 IP 规则必须位于任何 IP、GEOIP 规则之前，包括自行添加的 `DOMAIN`、`DOMAIN-SUFFIX`、`DOMAIN-KEYWORD` 规则。将 IP 类规则提前会触发原本可以避免的 DNS 查询，使设备面临 DNS 污染风险。

### 广告规则与内存

在移动设备上启用 `reject_extra` 前请评估内存占用。各文件的输入条数见清单，各组之间可能存在重复。

### IP-ASN 数据

`mihomo/ip/ai.txt` 包含 `IP-ASN` 规则。mihomo 首次加载该规则时需要 `ASN.mmdb`。

### mihomo 快速开始

请将 `[PROXY]` 替换为实际策略组名称。示例中的 `ai_ip` 不主动触发解析，`china_ip` 允许解析尚未取得 IP 的域名。若为后者也添加 `no-resolve`，这些域名可能落入后续代理规则。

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
  - RULE-SET,china_ip,DIRECT
  - MATCH,[PROXY]
```

### Shadowrocket 快速开始

将 `[PROXY]` 替换为实际策略名称，并保持 `DOMAIN-SET`、`RULE-SET` 非 IP 规则、IP 规则的先后顺序。

示例中的中国大陆 IP 列表没有逐条指定 `no-resolve`。域名请求落到这组规则时可能触发本地 DNS 查询，请根据设备的 DNS 策略决定是否启用。列表沿用上游 List 格式，各客户端对进程、协议及 ASN 规则的支持可能不同。

```ini
[Rule]
DOMAIN-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/domainset/reject.conf,REJECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/non_ip/domestic.conf,DIRECT
RULE-SET,https://zhzy223.github.io/sukka-ruleset-mrs/sr/ip/china_ip.conf,DIRECT
FINAL,[PROXY]
```

## 订阅异常与恢复

更新后无法加载规则时，先查看客户端日志，检查订阅地址、文件格式、`behavior` / `format` 和规则顺序。mihomo 还应检查 `path` 指向的本地文件是否下载完整，并用 `manifest.json` 中的 SHA-256 核对实际取得的文件。

如果新版规则造成分流或拦截异常，暂停对应规则的自动更新，恢复此前验证过的本地备份；没有备份时，可先停用有问题的规则，再对照上游变更逐项排查。不要用来源不明的第三方文件覆盖本地规则。

如果线上清单与文件校验不一致，维护者应查看仓库 GitHub Actions 的最近运行记录。构建校验失败不会发布新内容；上线校验失败不会自动回滚，可等待下次定时构建，或手动选择 `force_rebuild` 重新发布。恢复后还需核对线上清单和客户端实际下载的文件。

## 同步、构建与发布校验

发布时以指定 Git 提交为准。构建器逐路径核对工作副本和提交中的文件内容，随后对照上游复验发布文件、弃用项和 MRS 覆盖范围。合法增删随提交变化，同类等量替换也会被发现。原始目录没有 Git 历史时只能依赖内容校验和数量下限，无法证明来源完整。

本地复验请使用构建时的脚本、上游检出目录和 mihomo。省略 `--source-dir` 仅检查发布目录自身，不能证明与指定上游一致。

```sh
python3 build_rules.py verify --out-dir dist --source-dir _upstream --upstream-commit "$(git -C _upstream rev-parse HEAD)" --mihomo ./_mihomo/mihomo
```

- GitHub Actions 按 UTC 计划 `15 */4 * * *` 每 4 小时从 <https://github.com/SukkaLab/ruleset.skk.moe> 同步。
- 使用固定版本的 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)，具体版本以构建时的工作流配置为准。转换程序先通过 SHA-256 校验，再编译全部 `.mrs` 文件。
- 每份 `.mrs` 均须解码并核对域名或网段覆盖范围。合并相邻网段或冗余子域后，解码条数可能少于输入条数。
- 每次同步都重新构建并核验文件。工作流比较整个发布目录与 `gh-pages` 的 Git 树。内容有变化时，先更新分支再部署 Pages。分支内容相同时，逐份下载核对线上文件，全部一致才跳过部署。下载失败或摘要不符会触发重新部署。手动选择 `force_rebuild` 可强制部署。
- 部署后逐一核对线上清单、全部活跃规则、首页、LICENSE 和 NOTICE 的 SHA-256。
- 构建校验失败会阻止部署。上线校验失败会标记工作流失败，已部署的内容不会自动回滚。下次定时运行会重新构建，也可手动选择 `force_rebuild`。

## 许可与第三方归属

详细许可和归属见 [`LICENSE`](LICENSE) 与 [`NOTICE`](NOTICE)。

- 本仓库构建脚本，以及除下列 4 份中国大陆 IP 文件外的全部规则文件，采用 **AGPL-3.0**，与上游 `SukkaW/Surge` 一致。
- `mihomo/ip/china_ip.mrs`、`mihomo/ip/china_ip_ipv6.mrs`、`sr/ip/china_ip.conf`、`sr/ip/china_ip_ipv6.conf` 采用 **CC BY-SA 2.0**。上游数据来源包括 <https://chnroutes2.cdn.skk.moe/chnroutes.txt> 与 <https://github.com/gaoyifan/china-operator-ip>。
- CI 使用的转换程序 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 采用 **GPL-3.0**。

### 上游空集合

上游移除占位域名后，六个地区（EU、HK、JP、KR、TW、US）的双端流媒体 IP 文本及 Clash 的 cloudmounter、reject-url-regex 可能暂时没有规则。仅对 `KNOWN_EMPTY_TEXT` 中的路径接受完整文件头、明确的 `# Size: 0` 和紧随头部的 EOF。保留原文、原 URL 和清单中的真实零计数，恢复有规则时自动正常发布。零字节、截断、未批准的空集和空 MRS 源仍阻止发布。新增例外前需核对上游历史和客户端兼容性。
