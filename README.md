# 卷密钥在险可读性与吊销履约台

离线裁定租户旧密钥吊销后哪些卷仍可解密。它模拟密钥目录、卷信封和吊销交付三个可独立运行的控制面：每个子系统保存自己的实体和状态，也在实际轮换中相互制约。输入是本地 JSON，证书和包封字符串都是合成数据；不接入真实 KMS、CSI 或集群。

## 安装和运行

需要 Python 3.11+ 与 SQLite。仓库根目录：

```bash
python -m pip install . --no-deps --no-build-isolation
python -m unittest discover -s tests -v
python -m volume_keyring key --db key.sqlite --fixture fixtures/key-normal.json
python -m volume_keyring envelope --db envelope.sqlite --fixture fixtures/envelope-normal.json
python -m volume_keyring revoke --db revoke.sqlite --fixture fixtures/revoke-normal.json
```

后三条命令各自在空数据库上运行。信封和吊销 fixture 的 `setup` 是显式的前置业务事件，不是隐藏的全局状态。观察不同结果：

```bash
python -m volume_keyring key --db key-bad.sqlite --fixture fixtures/key-failure.json
python -m volume_keyring envelope --db envelope-bad.sqlite --fixture fixtures/envelope-failure.json
python -m volume_keyring revoke --db revoke-bad.sqlite --fixture fixtures/revoke-failure.json
```

每个业务结果都是单行 JSON 的 `status` 和具体原因。格式错误会由命令行报错；`rejected`、`blocked`、`deferred` 是可观察的业务结论。测试打印实际导入的 `volume_keyring.__file__` 以确认运行的是本仓库代码。

## 三个业务子系统

### 密钥目录

`key` 命令只接纳连续的新世代和非空证明，`grant` 以租户、卷、密钥世代和修订号决定授权。旧修订不能复活已撤销的授权。`volume` 管理卷在线状态及修订号，迟到状态不覆盖新状态。`lose` 将密钥标为遗失，并列出仍依赖它的卷；这是独立于轮换计划的事故判定。持久实体为 `keys`、`grants`、`volumes` 和 `key_incidents`。

### 卷信封

activate 命令可在保存过的历史信封仍可读时，按 expected_current_generation 乐观前提将它重新设为当前凭证；这是一项有独立证据的恢复动作。fixtures/activate-old-after-plan.json 展示计划已经 ready 后恢复旧世代，吊销执行时必须重新扫描并改判 blocked。已吊销或遗失的历史密钥不能激活。

`envelope` 或 `wrap` 对卷重包封。只有该卷租户的当前有效密钥、匹配世代的未撤销授权、在线卷和正确证明才能提交。它支持旧信封世代的乐观前提、包封内容摘要核验和中断模拟。失败尝试写入 `wrap_attempts`，但旧 `envelopes` 不变；成功后新旧版本均写入 `envelope_versions`，因此能检查重包封前旧凭证的可读性。`read` 输出卷及指定历史世代的可读性，`restore` 按恢复请求的预期包封世代裁定是否可恢复。持久实体为当前信封、历史信封、尝试账本和恢复核对。

### 吊销交付

`plan` 为旧世代建立计划，登记每个卷的初始和当前信封世代。没有活跃后继密钥，或者任一卷仍依赖旧世代，计划就阻断。`revoke` 在提交时重新查所有卷，避免计划后出现的旧依赖被漏掉。吊销判断还会扫描仍在保留期内的对象引用：只要某份保留内容的材料无法仅由后继世代仍活跃的 wrap 重构（例如还只在旧世代包封），旧世代就不能吊销；对象没有同名新世代 wrap 但其材料可由新世代其他材料重构时不误拦。只有全部迁移且后继密钥有效才把旧密钥置为 revoked，同时为每卷保存可用性证明。`report` 从当前数据库重算租户卷可读性和计划状态。旧凭证在吊销前可读，吊销后不可读；现用新信封仍可读。持久实体为 `revocations`、`revocation_items` 和 `availability_proofs`。

### 联合退场销毁

`retire-plan` 把退场申请绑定到具体旧 blob 身份（不按明文摘要判断），并在申请时刻封存固定材料目录：只有已登记素材（`material.REGISTERED_SEEDS`）可开场，活动后新增的外部原始材料不进入销毁证明，只在证据中列为未封存 DEK。计划同时执行活动上限：最多三个目标 blob、四个 DEK、八个有效保留引用，材料向量不超过八个独立符号，只处理申请时刻仍有效的保留义务。

提供两种可供调用方选择的实际安排，均由 `retire-step` 逐事件提交真实回执（不存在可回滚的批量 SQL）：

- `copy_purge`：把目标 blob 仍在保留期内的内容复制到独立迁移 DEK、逐引用换指针，再物理 purge 旧 blob。只搬仍被保留的内容，旧材料 K1/K2/K3 保持可用，之后仍可再 seal。
- `material_shrink`：先求使每份目标材料退出可重构跨度的最小已封存 DEK 集合，把所有落在待销毁 DEK 上的保留对象（含非目标 blob）迁走，再逐份 destroy-dek。旧 blob 即使还在介质上，其材料也无法由剩余库存材料重构，恢复与再 seal 均失败。

`retire-step` 对 purge/destroy 先做保护检查：发现未迁移的在保留期引用即阻断，绝不删除新义务来满足旧计划。复制失败、指针不匹配或中断后，已成立的复制、换指针和销毁事实保留为 done 回执，重启从后续 pending 步骤继续；同一步骤重放返回原回执。`retire-verify` 与 `retire-finalize` 同时证明两个结论：每个尚存目标 blob 的材料不在封存目录活跃库存的可重构范围内（有真实 purge 回执的 blob 据此排除），以及每个有效保留引用的属主仍能逐字读到原内容。持久实体为 `retire_requests`、`retire_sealed` 和 `retire_steps`。

## 一致性与证据

每个有 `event_id` 的命令都保存完整输入与结果，同一 ID 同内容重试返回原结果，换内容重试拒绝。动作与事件账本在一个 SQLite 事务中提交。拒绝、延迟、成功均写 `decisions` 原因与输入摘要。租户身份、卷修订、授权修订、密钥世代、信封世代和计划 ID 都在持久数据中可查。中断不会出现半个新信封；计划执行时按当前依赖重查，不依赖旧报告。

自动化测试覆盖失序世代、撤销授权、旧凭证可读窗、离线卷、失败重包封、跨卷部分完成、密钥证明隔离、重复吊销、恢复世代匹配、密钥遗失等决定，以及从空数据库运行正常和失败 fixture。

## 尚未实现的边界

硬件安全模块、跨区域托管、租户自带密钥、用途分离、快照密钥派生、离线 escrow、轮换性能预算和合规保留窗口均不在本版范围内。
# Shared object-store mock

DEKs also carry finite binary material vectors, up to eight independent symbols.
These public vectors describe relations among unknown synthetic secrets, not
the secret values themselves. A tenant can read a blob when its actually live,
generation-backed wraps span the blob's material vector. Destroying a DEK
removes that stored component and its wraps; other components can still permit
real reconstructed reads. `object-recover-dek` records such a reconstruction.
This is a deterministic information model, not real-world cryptography.

`object-dek`, `object-put`, `object-seal`, `object-attach` and `object-read`
provide independently observable shared ciphertext references. A blob can have
references from two tenant volumes and distinct generation-backed DEK wraps.
The mock stores synthetic payloads, not real encrypted data; readability means
that the reference, blob, DEK and an original directory key path are all live.

Individual copy/repoint/purge/destroy operations are exposed through the same
fixture CLI and event replay boundary. Copying retains a payload digest under a
distinct DEK; repointing checks content and the old physical blob identity.
Retention prevents destructive primitives while a retained reference remains.
There is no automatic deletion or retirement planner in this source.

