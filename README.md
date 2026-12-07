# node-pipeline

自动节点流水线：每 2 小时从公开免费节点池抓取 → 去重 → 存活验证 → 按 ASN/归属分类 → 发布固定地址的订阅。全部运行在 GitHub Actions 上，不依赖任何本地机器。

**状态页**：GitHub Pages（docs/），展示最近一轮的漏斗数据与订阅地址。

## 订阅（固定地址）

基础地址：`https://raw.githubusercontent.com/xzm1219311/node-pipeline/main/out/`

| 分类 | Clash YAML | base64 URI |
|---|---|---|
| 1A 美国家宽+原生 | `1a-us-home.yaml` | `1a-us-home.txt` |
| 1B 其他国家家宽+原生 | `1b-other-home.yaml` | `1b-other-home.txt` |
| 1C 干净机房 | `1c-dc.yaml` | `1c-dc.txt` |
| 1D 普通兜底 | `1d-general.yaml` | `1d-general.txt` |
| 2 高速稳定 | `2-fast.yaml` | `2-fast.txt` |
| 3A 美国家宽硬骨头（链式） | `3a-us-home-chain.yaml` | `3a-us-home-chain.txt` |
| 3B 其他家宽硬骨头（链式） | `3b-other-home-chain.yaml` | `3b-other-home-chain.txt` |

状态数据：`out/meta.json`（更新时间、漏斗统计、各分类计数）。

## 诚实标注

- 流水线在 GitHub Actions 海外 runner 上运行：存活与延迟均为**海外视角**实测。
- **国内直连可达性无法从海外实测，本项目不做该验证**，不声称任何节点“国内直连已验证”。
- 家宽/原生判定 = ip-api 浅筛（hosting/proxy/ISP 字段）+ ASN/机构关键词复核，宁缺毋滥；机房不标家宽。自动判定可能有个别误判。
- 节点全部来自公开免费池，寿命短、波动大，这是这类节点的固有属性；订阅每 2 小时换一轮。

## 结构

- `pipeline.py` — 流水线本体（抓取/解析/去重/预筛/mihomo 真实转发验证/分类/发布）
- `sources.json` — 公开数据源清单（均为 2026-12-03 人工复验过的公开池）
- `.github/workflows/pipeline.yml` — 每 2 小时定时 + 手动触发
- `out/` — 订阅产物与 meta.json（由 Actions 自动提交）
- `docs/` — GitHub Pages 状态页
- `REPORT_FOR_MUSE.md` — 逐阶段开发记录
