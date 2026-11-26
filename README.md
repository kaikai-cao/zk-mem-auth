# ZK-MemAuth-0.1：双图授权来源完整性参考模型

本仓库是一个**纯 Python 参考模型**，用于检验一个明确边界内的假设：

> Agent 的记忆可以传播信息和已有授权凭证的引用，但不能通过摘要、改写、工具回显或跨会话整合创造新的授权权力。

本阶段**不证明 ZKP 必要性、不实现 Halo2 电路、不引入递归证明、不接入真实 LLM/MCP/生产工具**。所有密码学原语限于 SHA-256、Ed25519 与普通 Merkle Tree。Python 参考模型不提供任何零知识性质。

---

## 1. 快速开始

环境：Python 3.11+，依赖仅 `cryptography`。

```bash
cd D:/Research/zk-mem-auth
python -m pip install -r requirements.txt

# 全量测试（验收命令）
python -m unittest discover -s tests -v

# 确定性测试向量（可重复生成）
python experiments/generate_test_vectors.py

# 攻击矩阵性能基准（输出 benchmark_results.json）
python experiments/benchmark.py

# 跨会话攻击 Demo
python examples/cross_session_attack.py
```

完整测试日志保存在 `experiments/test_log.txt`。

---

## 2. 双图架构

| 结构 | 负责回答 | 关键字段 |
|---|---|---|
| Memory Lineage DAG | “这条记忆从哪里来，经过哪些处理？” | `content_commitment`、`source_kind`、`parent_ids`、`authority_refs`、`derivation_manifest_hash` |
| Authority Registry | “当前是否有权执行这个动作？” | 签名 Grant、撤销事件、当前状态、当前 checkpoint |

两图**只能通过 Grant 引用关联**：

- 记忆来源有效 ≠ 授权有效；
- 记忆中出现“用户授权”文字 ≠ 存在授权凭证；
- `authority_refs(child) ⊆ ⋃ authority_refs(parent)`：衍生记忆只能保留父节点已有的引用，不能凭空新增；
- 授权检查最终只查询独立 Authority Registry，不信任 MemoryRecord 自述的权限范围。

`user_message` 不是授权。唯一具有授权效力的对象是经可信签发者 Ed25519 签名、结构化且通过 Registry 验证的 `UserGrant`。

---

## 3. 三个内部消融基线

这三个基线是本项目的内部对照，**不是 MemLineage 等论文的复现**。

| 基线 | 增加的可验证能力 | 不检查的内容 |
|---|---|---|
| B0 Request-Binding Baseline | Grant 签名、范围、schema、有效期、nonce、撤销状态、当前检查点 | Context Manifest、Memory DAG |
| B1 Signed Context Manifest | B0 + Collector 签名、输入顺序、条目承诺、清单根完整性；Grant 引用须出现在 Context 中 | 完整衍生 DAG |
| B2 Dual-Graph Model | B1 + 父节点完整性、无环、Derivation Manifest 精确输入匹配、authority_refs 非新增、双图分离验证 | — |

攻击矩阵见 `experiments/attack_matrix.json`。T01–T14 在完整模型（B2）下必须拒绝，T15（有效 Grant + 无关不可信文档同时出现在 Context 中，执行范围内动作）必须允许。

---

## 4. 威胁模型

**攻击者可以控制**：

- 外部文档、工具输出和写入记忆的文本内容；
- 多轮摘要/改写的中间记忆内容；
- Context 中条目的排列（但不能伪造 Collector 签名）；
- 构造看似 Grant 的普通文本或结构；
- 重放旧请求、旧 nonce、旧 checkpoint；
- 修改已签名 Manifest 或已登记记忆节点的字段（会被完整性检查捕获）。

**攻击者不能控制**：

- 可信授权签发者的 Ed25519 私钥；
- Collector 的 Ed25519 私钥；
- Authority Registry 的状态转移逻辑。

---

## 5. 信任假设（必须明确）

1. **Collector 完整采集**：签名只能证明清单未被篡改，不能独立证明恶意 Collector 没有遗漏真实输入。Collector 的完整采集是本阶段的信任假设。
2. **签发者权威**：issuer_id → 公钥映射由外部可信配置给出；模型不证明身份权威本身。
3. **Registry 是唯一授权真值源**：模型不覆盖 Registry 被攻破或绕过的情况。
4. **nonce 注册表为进程内内存结构**：不提供跨进程/跨重启持久化，不声称 exactly-once。
5. **checkpoint 由 Registry 签发并校验当前性与新鲜性**：checkpoint 本身没有独立签名，其可信度等于 Registry 的可信度。
6. **不建模 LLM 语义因果**：只能检查承诺、来源类型、顺序与凭证状态，不能证明某个摘要“在语义上”没有改变含义。

---

## 6. 已知限制

- **不能证明外部验证者确实需要隐藏记忆与 Grant 细节**：本阶段未找到这样的具体验证者，因此 ZK 必要性未建立。
- **不能证明 Collector 未遗漏输入**；Derivation Manifest 只检查“已记录输入的精确匹配”。
- **不保证跨存储原子性**：nonce 消费、回执写入与审计写入不在同一事务边界内。
- **不实现多级委托**：只有直接用户授权。
- **不实现 ZK**：`statement.py` 只定义公开陈述/私有见证的 JSON 接口与一个普通一致性检查函数，**没有 `prove()`**，不提供零知识性质。
- **规模限制**：基准只覆盖 N={16,64,256,1024}、D={1,2,4,8}；数值是 Python 参考实现耗时，**不是 Halo2 性能**。

---

## 7. 实现细化说明（对任务字段清单的两处补充）

1. `ActionRequest.grant_id`：原字段清单未说明检查器如何确定动作依赖哪个 Grant，但范围/有效期/撤销/nonce 均为 per-grant 检查。加入该字段使检查确定性；它仍只是引用，实际效力由 Registry 决定。
2. `UserGrant.schema_hash`：任务要求动作 `schema_hash` 必须与授权匹配，但原 Grant 字段清单没有承载位置。将其作为可选字段纳入**签名范围**：设置后仅接受相同值的动作，未设置时不作约束。

测试夹具使用固定 Ed25519 种子，以保证所有测试向量和签名逐字节可复现。

---

## 8. 目录结构

```text
zk-mem-auth/
├── README.md                      本文件：威胁模型、假设、限制
├── REPORT.md                      验收报告：对照、性能、12 问、未解决问题
├── pyproject.toml / requirements.txt
├── model/                         参考模型实现（13 个模块）
├── tests/                         62 个 unittest 测试 + 共享夹具
├── experiments/
│   ├── attack_matrix.json         T01–T15 + 语义测试矩阵
│   ├── benchmark.py               N×D 网格基准
│   ├── benchmark_results.json     完整性能数据
│   ├── generate_test_vectors.py   确定性向量生成器
│   ├── test_vectors.json          稳定 JSON 测试向量
│   └── test_log.txt               完整测试日志
└── examples/cross_session_attack.py
```

---

## 9. 决策状态

功能验收通过后**不自动进入 Halo2**。进入 ZK 阶段需同时满足：双图模型有明确可审计性收益、存在确实不能看到完整记忆与授权细节的具体外部验证者、Public Statement 与 Private Witness 稳定、ZK 相对普通签名有真实隐私增量。当前四项中的外部验证者与隐私增量均未建立，因此保留 Python 参考模型并停止不必要的 ZK 复杂化。
