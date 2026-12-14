# taintpath · 设计说明

## 定位
用声明式 DSL 描述 SOURCE/ASSIGN/SANITIZE/SINK，输出带每一跳行号的完整污点传播路径。

## 核心机制
路径 L1 SOURCE req ← L2 ASSIGN name ← L3 ASSIGN cmd ← L4 SINK exec；SANITIZE 后不再报

## 数据流
输入 → 解析/归一 → 规则匹配/状态机 → Report（单一数据源） → text/json 两种渲染。

## 约定
- 两格式同结论：渲染层只读同一个 Report，不各自判断。
- 静默可见：无 finding 时写 note 说明检测边界。
- 零第三方依赖：全部用 Python 标准库实现解析器。

## 后续
从 AST 自动抽取 DSL；支持别名/反射建模；与 secgraph 合并成跨工具证据链
