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

- 阶段 1（骨架）：抓取+多格式解析（Clash YAML / base64 / URI 列表）+去重+TCP 预筛+分类+八类产物（7 分类×2 格式）+meta.json+状态页；workflow MODE=prefilter。运行结果待首轮 run 后补记。
