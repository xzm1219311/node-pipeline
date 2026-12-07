# REPORT_FOR_MUSE — node-pipeline 开发记录

## 背景

旧六个抓取项目（node-dashboard / Direct-NodeHub / NodeDepot / free-node-hub / NodeHarbor / HomeSub）的统一死因：前端做完、后端流水线没有一个挂在持久定时调度上。审查记录见用户侧存档《旧抓取页面审查-2026-12-07》。

本项目结构性修正：流水线跑在 GitHub Actions（每 2 小时 cron + 手动触发），公开仓（Actions 额度不受私人仓分钟限制），产物提交回仓库固定路径，GitHub Pages 状态页只读展示 meta.json。

产品规格沿用 NodeDepot 分类设计：1A 美国家宽+原生 / 1B 其他家宽+原生 / 1C 干净机房 / 1D 普通兜底 / 2 高速稳定 / 3A·3B 家宽硬骨头（YAML 内置 dialer-proxy 链式）。每类出 Clash YAML + base64 URI 两格式。

数据源：2026-12-03 人工复验存活的公开池（Au1rxx 全量+ISP 分片、OgdenThomas 美国住宅分片、oversizexl/FreeSubsCheck、Ariston gold、0xRadikal top100、wzmwayne AIO、nodesradar、node-sub-zixf、Barabama），见 sources.json。

判定方法（沿用 2026-12-03 复验方法论）：
- 国家归属以 IP 实际数据为准，不信节点名标注（v2go 美国分片曾大面积归属造假）。
- 家宽 = ip-api hosting=false、proxy=false，且 ASN/ISP/机构名不命中机房关键词表；宁缺毋滥。
- 1C 干净机房 = 机房但 proxy 标记为 false（未被标滥用代理）。

已知限制（如实记录，不假装解决）：
- runner 在海外，**国内直连不可测**，meta.json 与状态页均明示。
- ip-api 免费档限速（100 条/请求、15 请求/分钟），流水线内 pacing 4.3 秒/批。
- base64 URI 无法表达链式，3A/3B 的 txt 版只有家宽节点直连，链式只在 YAML 版。
- wireguard 等个别类型无可靠 URI 导出，txt 版会跳过并在 meta 计数（txt_skipped_no_uri）。

## 阶段记录

- 阶段 1（骨架）✅ 已跑通：run 47860585965（2026-12-07T15:58Z，success）。首轮数据：原始 5361 → 去重 1721 → TCP 存活 1525 → 发布 956；1A=7、1B=96、1C=300（触顶截断）、1D=300（触顶截断）、2=150、3A=7、3B=96；单轮 75 秒。meta.json 与 14 个产物文件均已提交，状态页已启用 Pages。
  - 首轮发现并修正：OgdenThomas 分片路径已变更（residential-by-country/ 取消，改走 output/by-country/clash-US.yaml）；Edsel-Rahimi/Ariston 仓库已不存在（API 404），从数据源移除，其"发布方双引擎验活池"的角色由 oversizexl 与 0xRadikal 覆盖。
- 阶段 2（内核验证）✅ 已跑通：run 47861375315（2026-12-07T16:02Z，success，含 mihomo 下载步骤）。数据：原始 5381 → 去重 1727 → TCP 存活 1537 → **内核真实转发存活 745**（mihomo delay 接口实测 1727 个候选，61 秒测完；TCP 通但不转发的节点被淘汰，这正是旧项目缺的那道关）→ 发布 627；1A=3、1B=36、1C=123、1D=300（触顶）、2=126（延迟 ≤1000ms 按实测升序）、3A=3、3B=36；单轮 134 秒。OgdenThomas 新路径生效（20 条）。
- 阶段 3（链式+收尾）✅ 已跑通，最终配置连续两轮 success：run 47862463661（16:07Z）与 run 47863278587（16:11Z）。已实查 3A 的 YAML：含 FRONT 前置组、3 个家宽节点各带 dialer-proxy: FRONT，chain_enabled=true。最近一轮（16:13Z 产出）：原始 5381 → 去重 1727 → TCP 存活 1531 → 内核验证存活 725 → 发布 607；1A=3、1B=37、1C=108、1D=300（触顶）、2=119、3A=3、3B=37；单轮 135 秒。此后由 cron 每 2 小时（:23 分）自动运行，无需任何本地机器。

## 维护方式

- 加/换数据源：改 sources.json 后推 main，下一轮生效（priority 1=住宅分片优先保留，2=发布方已验活池，3=大池）。
- 改分类口径：pipeline.py 的 DC_KEYWORDS 与 classify()；改阈值：assign_categories() 里的各类上限与分类 2 的 1000ms 门槛。
- 排障：先看 out/runlog.txt（每轮的逐源与逐阶段日志）和 out/meta.json；workflow 层面的失败看 Actions 的 jobs 步骤结论。pipeline 步骤设了 continue-on-error 且提交步骤 always()，所以崩溃时 runlog 与错误版 meta 也会被提交上来，不会静默无产物。
- 注意：产物提交用 workflow 自带的 GITHUB_TOKEN；若仓库改名/转移，README 与状态页里的 raw 地址需同步改。
