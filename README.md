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

`plan` 为旧世代建立计划，登记每个卷的初始和当前信封世代。没有活跃后继密钥，或者任一卷仍依赖旧世代，计划就阻断。`revoke` 在提交时重新查所有卷，避免计划后出现的旧依赖被漏掉。只有全部迁移且后继密钥有效才把旧密钥置为 revoked，同时为每卷保存可用性证明。`report` 从当前数据库重算租户卷可读性和计划状态。旧凭证在吊销前可读，吊销后不可读；现用新信封仍可读。持久实体为 `revocations`、`revocation_items` 和 `availability_proofs`。

## 一致性与证据

每个有 `event_id` 的命令都保存完整输入与结果，同一 ID 同内容重试返回原结果，换内容重试拒绝。动作与事件账本在一个 SQLite 事务中提交。拒绝、延迟、成功均写 `decisions` 原因与输入摘要。租户身份、卷修订、授权修订、密钥世代、信封世代和计划 ID 都在持久数据中可查。中断不会出现半个新信封；计划执行时按当前依赖重查，不依赖旧报告。

自动化测试覆盖失序世代、撤销授权、旧凭证可读窗、离线卷、失败重包封、跨卷部分完成、密钥证明隔离、重复吊销、恢复世代匹配、密钥遗失等决定，以及从空数据库运行正常和失败 fixture。

## 尚未实现的边界

硬件安全模块、跨区域托管、租户自带密钥、用途分离、快照密钥派生、离线 escrow、轮换性能预算和合规保留窗口均不在本版范围内。
# Offline rotation worker model

`rotation-channel` registers an immutable downtime calendar. `rotation-enqueue`
records a volume task, its frozen source generation, target generation, service
cost, release tick and eligible channels. `rotation-tick` is the existing FIFO
dispatcher: a channel runs one non-preemptive task, and each tenant has one
device slot across all channels. Completion invokes the original `wrap`, so
the volume envelope and its retained history really change, or the original
authorization/generation/precondition checks cause a real failed task.

A running task holds a trusted local source-key handle. The handle can verify
historical envelopes of that tenant and generation independently of a later
directory revocation; physical loss is a distinct incident. This is a synthetic
device model, not a real KMS. Completion or failure clears the handle, while
inspection and tick receipts retain the original timing. No external process or
platform run is created.

`key-stage` prepares a sequential generation and its earliest activation tick
without making it current. `key-activate` makes a ready staged generation
current. These are manual primitives: activation does not complete pending
worker callbacks, and a callback still uses the original current-generation
rules.

## Staged rotation campaigns (bridge generation planning)

A campaign freezes one batch input into an immutable activity: per-volume
target-2/3 work profiles (cost 1–3 ticks, release tick, eligible channels),
the channel calendars, the gen-3 readiness tick, a final deadline, and positive
per-tenant weights. Every volume of a participating tenant that still depends on
an old generation must have a profile, or planning is rejected; the gen-2
bridge wrap is allowed only where the volume profile permits it, and every
volume must finish at gen 3. New work always starts from the generation that is
really readable at that moment, under the unchanged authorization and
current-generation rules.

`rotation-campaign-plan` is read-only. It enumerates every bridge/direct path
combination and, by depth-first scheduling over real channel and per-tenant
device-slot intervals (maintenance windows and non-preemptive occupancy are
judged on the whole interval, not the start tick), keeps only the
non-dominated arrangements over two minimized objectives: the count of
actually started processings, and the weighted old-generation availability
duration. The duration for a tenant runs from tick 0 until its gen-1 key is
really closed, so it is counted once per tenant and weighted, never summed over
that tenant's volumes. Each returned option carries concrete, executable
per-volume paths with channel, start/submit ordering, activation and real
revocation steps — there is no single "transition everything / direct
everything" switch that hides a middle option.

`rotation-campaign-select` re-validates that the frozen inputs still hold, then
materializes real `rotation_tasks` rows and ordered campaign steps. Until an
option is selected nothing is enqueued, and FIFO tasks that no campaign owns
keep their original dispatch path. On each `rotation-tick`, real running tasks
complete first through the original `wrap`; only then does the selected
campaign run its ordered steps (activate → close → start). A bridge target-2
wrap that an active campaign still depends on must produce a real committed
envelope before the current generation may advance: both `key-activate` and the
ordinary `key` creation entry call the same gate, so the current generation can
never be raised past an uncommitted transition. After the real wrap succeeds in
the same tick, gen 3 is activated and the gen-3 work becomes eligible.

Old-generation closure has real effect: the campaign calls the existing
`plan`/`revoke` only when no in-flight device handle of that generation remains
and no envelope still depends on it. The old key then reads as unavailable while
the current envelope stays readable. A processing counts as a start the moment
it actually launches (failures are not subtracted and no envelope is faked);
authorization, directory and plan operations are not processings. If a grant is
withdrawn, a key is lost, or another frozen input drifts so the remainder is no
longer feasible, the campaign stops advancing and is reported invalid rather
than refusing the safety action or replaying an old success over new state;
committed envelopes, task history and the real prefix are retained and any
replan must build on what actually happened. `rotation-campaign-inspect` reports
the campaign state, steps, tasks, started count and live handles. Bounds: up to
three tenants, six volumes, two channels and twelve ticks per campaign.

