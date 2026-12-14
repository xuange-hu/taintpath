# taintpath

[![ci](https://github.com/xuange-hu/taintpath/actions/workflows/ci.yml/badge.svg)](https://github.com/xuange-hu/taintpath/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue)](https://www.python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

> **数据流安全分析** · 零依赖 · 证据式输出 · 两种格式同一结论

## 定位（一句话）
用声明式 DSL 描述 SOURCE/ASSIGN/SANITIZE/SINK，输出带每一跳行号的完整污点传播路径。

## 市场痛点
污点分析工具要么太重（ needing compiler）要么只给结论不给路径，审计无法复核。

## 安装

```bash
git clone https://github.com/xuange-hu/taintpath
cd taintpath
pip install -e .
taintpath --help
```

装完就有 `taintpath` 命令；也可以不装，直接 `python -m taintpath`。PyPI 上还没有发布，`pip install taintpath` 目前会 404；要钉版本就用 `pip install "taintpath @ git+https://github.com/xuange-hu/taintpath@v1"`。

## 三步跑通

```bash
cd taintpath
python -m taintpath demo --dir demo-out --format text
```

真实输出（本机实跑）：

```text
taintpath report
  statements : 6
  findings   : 1
  [critical] TP001 cmd -> exec (source=user)
             L2: SOURCE req<-user
             L3: ASSIGN name<-req
             L4: ASSIGN cmd<-name
             L5: SINK cmd->exec
  note: paths are from the declared DSL only; each hop cites its statement line
```

每一跳都带自己的行号，所以「为什么判定这条路径污点可达」是可以逐行复核的；在链上加一条 `SANITIZE`，这条路径立刻不再报。

不传 `--format` 默认 text；传 `--format json` 得到结构化结果，两种格式**共用同一 Report**，结论一致。
`--fail-on` 可设门禁（默认 none，不拦截）；有发现时按严重级返回 exit 1。

## 配置文件
`config/example.yaml` 给出关键可调参数（本工具本体零依赖，配置示例用于说明可调维度与集成方式）。

## 验证标准

```bash
PYTHONPATH=src python -m pytest -q -o addopts=
```

- 全部测试通过（本仓 9 项）
- text 与 json 的 finding 数与规则号一致
- demo 在干净目录可复现，输出含真实证据行
- 空输入必须产出可见 note（「无发现 ≠ 安全」）

## 设计身份

1. **证据可复核**：每条结论带行号 + 原始证据行，能自己验证而非被信任。
2. **静默即失败**：无命中时显式说明检测边界，不让用户误以为通过即安全。
3. **异常兜底宽**：解析失败给明确错误，不吞掉、不裸栈。

## 可扩展方向
从 AST 自动抽取 DSL；支持别名/反射建模；与 secgraph 合并成跨工具证据链

## 许可
MIT · xuange-hu

## 同一支工具箱

单点工具各自好用，合起来才是流程：[seclint](https://github.com/xuange-hu/seclint)
按文件名把配置分派给十个审计器，把各自的 SARIF 归并成一份报告，并标出「两个不共享代码的引擎在同一行上都反对」的那几行。

其余工具：`entropy-lens`、`jwt-forensics`、`gitscrub`、`constant-time-audit`、
`blast-radius`、`attest-chain`、`policy-ce-engine`、`prompt-inject-lint` / `mnemovet`、
`sbom-poison-diff`、`pqscope`、`ctwatch`、`bpfwarden`、`workflowlint`、`rbacforge`、
`rustfence`、`taintpath`。

全库索引在 [@xuange-hu](https://github.com/xuange-hu)。
