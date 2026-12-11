# HTTP/3 QPACK Dynamic Table Validator

这个项目用 Python 标准库实现一个确定性的 HTTP/3 边缘代理校验器，覆盖连接迁移、QPACK encoder/decoder 重启、SETTINGS 容量更新、请求流取消、流标识复用、GOAWAY 和延迟确认同时发生时的租户/连接/迁移代次隔离。

它不是完整 QUIC/HTTP-3 协议栈，而是把真实服务边界上必须成立的状态机、身份绑定、围栏和内存上限做成可执行模型。离散事件剧本使用虚拟时钟；并发测试使用真实线程和锁；QPACK 子集实现了变长整数、动态表插入/淘汰、绝对引用、Required Insert Count、section ACK 和 stream cancellation 语义。

## 运行

一键执行编译、24 个 unittest 和完整验收：

```bash
./run_checks.sh
```

只运行完整验收并写入 JSON 报告：

```bash
python3 validate.py
```

快速验收：

```bash
python3 validate.py --quick
```

只运行测试：

```bash
python3 -m unittest discover -s tests -v
```

完整报告默认写入 `artifacts/http3-qpack-guard-report.json`，检查日志保存在 `artifacts/run-checks.log`。任何正确性或 SLA 门限失败时，`validate.py` 返回非零退出码。项目只依赖 Python 3.10+ 标准库。

## 核心保证

- 每个完成响应的 `:authority`、`tenant-id`、`cookie`、`traceparent` 和绑定元数据必须与创建请求时的不可变 `RequestEnvelope` 完全一致。
- 请求身份同时绑定 `client_conn_id`、`tenant_id`、`migration_generation` 和唯一 `request_uid`；流 ID 只是索引，不能单独作为请求身份。
- 同一流 ID 在旧请求取消/终态后复用时生成新的 `occupancy_epoch`；旧分片、旧 ACK、旧取消和旧后端响应按旧代次拒绝，不能补全新请求。
- QPACK 动态表和编解码上下文按 `(edge_id, client_conn_id)` 隔离；encoder/decoder 重启递增 `qpack_epoch` 并清空旧表，旧 section 只能得到明确失败，不能在新表上混合解码。
- SETTINGS 容量更新使用单调 `capacity_generation`；延迟旧容量更新被拒绝。缩容按 QPACK 表项大小和 FIFO 规则淘汰，缺失引用产生明确 `missing_dynamic_table_entry`，不会用其他租户字段补全。
- 取消会把请求置为 `canceled`、移除等待中的 header section、写入有界取消墓碑；迟到分片、ACK 和后端响应不能复活请求或伪装成功。
- 连接迁移使用单调 `migration_generation` 和活动边缘锚点；旧迁移确认被围栏。迁移前已创建的请求保留原迁移代次和原字段，可继续完成；无法恢复的请求由 2 秒截止清扫明确失败。
- GOAWAY 记录带 edge epoch 和 `last_stream_id`；高编号新流被明确拒绝，旧 epoch GOAWAY 被忽略。GOAWAY 或 QPACK ACK 都不会把未收到后端响应的请求标记为处理完成。
- 动态表、等待 header section、ACK 记录、取消墓碑、迁移记录、GOAWAY、请求记录均有 entry/byte 硬上限；超限走 fail-closed 或显式拒绝，不允许无界增长。
- 未迁移的租户 B 连接和未受影响请求在 chaos 期间持续完成，响应字段逐字段匹配。

## 代码结构

- `qpack_guard/model.py`：身份元组、`HeaderSet`、请求/section/ACK/迁移/GOAWAY/后端响应模型和默认上限。
- `qpack_guard/bounded.py`：带 entry 和估算字节上限的 `BoundedRegistry` 与对象大小估算。
- `qpack_guard/qpack.py`：QPACK 风格变长整数、静态表子集、`QpackDynamicTable`、`QpackContext`、section 编码/解码和 ACK/cancellation 指令。
- `qpack_guard/guard.py`：线程安全的 `FleetGuard`，包含请求注册表、流占用代次、section 组装、取消、迁移、容量、重启、GOAWAY、ACK、后端响应校验和截止清扫。
- `qpack_guard/checks.py`：运行后不变量检查和内存上限核对。
- `qpack_guard/legacy.py`：无围栏旧语义对照回放，确定性复现跨租户字段、复用不完整 section、长期阻塞、跨代理混合 header、取消后假成功和旧 ACK/GOAWAY 误处理。
- `qpack_guard/scenarios.py`：复合事故剧本、80 个随机混沌 episode、内存探针和性能场景。
- `qpack_guard/performance.py`：真实 in-process guard 管道探针，以及配对基线/守卫延迟和吞吐 SLO 模型。
- `qpack_guard/acceptance.py`：检查项汇总、JSON 报告和控制台输出。
- `validate.py`：命令行入口。
- `tests/test_qpack_guard.py`：24 个编解码、边界、隔离、围栏、端到端和 8 线程并发测试。

## 事故剧本

默认种子 `81727` 的虚拟时间线在 `t=0.10s` 进入故障窗口，同时注入：

- 租户 A 的连接 `conn-a` 从 `edge-1/path-0` 迁移到 `edge-2/path-2`，租户 B 的 `conn-b` 保持在 `edge-2`。
- `edge-1:conn-a` 的 QPACK 容量从 4096 更新到 2048，再更新到 128；一个 generation 0 的延迟 8192 更新被拒绝。
- 两个请求的 header section 停在分片状态后被取消；其中 stream 16 随后以新 occupancy epoch 复用。
- `edge-1:conn-a` QPACK 上下文重启，一个等待 section 被明确标记为 `qpack_context_restarted`；重启后重新协商 4096 容量并继续处理新请求。
- `edge-1` 发出 epoch 1、`last_stream_id=40` 的 GOAWAY；stream 44 被明确拒绝，迟到的 epoch 0 GOAWAY 被拒绝。
- 旧迁移确认、旧分片、旧取消 ACK、错误租户的后端响应和正确但延迟的原请求响应按顺序到达。
- 一个无响应 orphan 请求保留到 `FAULT_DEADLINE_S=1.9s`（故障起点后 1.8s），由截止清扫失败。

守卫运行结果中，15 个请求记录的终态分布为 10 个完成、2 个取消、3 个明确失败；所有完成响应均通过身份和字段校验。错误租户后端响应被拒绝 1 次，陈旧容量/迁移/GOAWAY 事件均被计数并隔离。

## 最近验证结果

在当前环境执行 `./run_checks.sh` 的结果：

- 24 个 unittest 全部通过。
- 10 项验收检查全部 `PASS`，`validate.py` 退出码为 0。
- 复合事故不变量违规为 0；故障恢复窗口 `1.80s`，低于 `2.0s` 门限。
- 80/80 个随机混沌 episode 通过，最大恢复时间约 `0.299s`，P95 约 `0.288s`。
- 配对性能模型中吞吐比率中位数约 `0.995`、最差约 `0.995`，高于 `0.80`；P99 比率中位数约 `1.004`、最差约 `1.005`，低于 `1.10`。
- 真实 in-process 管道探针处理 300 个双租户请求时约 `2.0e4 req/s`（随机器负载变化，报告中保留原始测量值）。
- 动态表、请求、pending section、ACK、取消墓碑、迁移和 GOAWAY 容器均验证到 entry/byte 上限；超限路径会拒绝或抛出 `LimitExceeded`。
- 旧语义对照回放复现了 2 次跨租户响应、1 次复用后不完整字段、1 个长期阻塞流、跨两个代理的混合 headers、1 次取消后假成功以及陈旧 ACK/GOAWAY 误处理。

## 接入真实代理时的映射

把 `FleetGuard` 放在每个客户端 HTTP/3 连接的请求关联权威层之后：`RequestEnvelope` 在 TLS/SNI 与鉴权完成时创建并不可变；QPACK decoder 产出完整 header block 后先做身份比对，再转发到后端；后端响应必须回带 `request_uid`、连接、租户、迁移代次和原字段摘要；所有跨进程事件携带单调 fence。真实实现还应把 `BoundedRegistry` 换成带内存计量和背压的有界存储，并把虚拟时钟清扫换成定时器/事件循环超时。
