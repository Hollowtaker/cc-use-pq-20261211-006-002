# SlewBox Archive 回转排土试车匣离线编解码与台阶堆存验签系统

`SlewBox Archive` 面向无稳定外网的露天矿大型全回转排土机联调试车场景，提供车载闪存监测卡带的二进制归档编解码、畸形字节流有界重同步恢复、跨固件协议版本转写，以及 125 米回转扇区排料堆存与趟次封签离线验签能力。

## 核心架构与目录职责

- `src/types/contracts.ts`：定义 `SBR1`（`v1` 定长粗格网）与 `SBR2`（`v2` 位打包差分流）协议常量、五类监测记录帧数据契约、结构化故障码及 `CRC-16/MODBUS`、`CRC-32` 与 `SHA-256` 校验原语。
- `src/bitpack/`：实现位级游标 `BitReader` / `BitWriter` 与 `riceSectorCodec`，支持 72 扇区（每 5 度一格覆盖 360 度回转圆周）稀疏游程掩码和 `ZigZag + Golomb-Rice` 一阶差分编码，严格拦截一元编码商跑飞、扇区越界、重叠倒退游程、尾部非零脏填充比特及非法 UTF-8 标签。
- `src/capsule/`：实现双层校验信封编解码（`envelope.ts`）、支持任意切块输入与伪魔数前瞻边界确认的流式重同步扫描器（`streamScanner.ts`），以及带规范逻辑摘要核验和亚格网精度保护的离线跨版本转写器（`transcoder.ts`）。
- `src/bench/`：实现全回转排土运动学台账（`kinematicsLedger.ts`）与趟次封签审计器（`passAuditor.ts`），管理传感器标定基准、自移步进转场坐标原点切换、未封签趟次零点回溯订正、台阶扇区累计堆存与坡顶沉降阈值，并区分原流重放、跨版本等价重复与同序号载荷篡改冲突。
- `src/coverage/`：SBR2 停采声明与实测覆盖范围交付子系统。`stopHandoff.ts` 是百万预留序号/十六段停采区间场景下体积 ≤8 KiB 的紧凑区间编解码交接件（ULEB128 差分 + CRC32）；`stopCoverage.ts` 用区间代数把封签窗口精确划分为“实际排料序号 / 已证实空档（封签实际采用的停采声明区间）/ 仍待补缺口”，解析封签 `adoptedDeclarationSeq` 绑定与封签前更正版本，并生成跨卡相交争议；`coverageDetail.ts` 产出同样受 8 KiB 约束的审核核查详情（区间分区、声明卡带证据指针、封签质量/扇区/峰值承诺逐项核对）；`stopScenario.ts` 提供确定性百万序号/十六段合成来件与第二张争议卡。
- `src/cartridge/journalStore.ts`：提供基于原子文件替换与清单摘要校验的离线卡带持久化仓，支持崩溃遗留临时文件清理、进程重启确定性重放及绑定原始字节偏移切片的试车放行凭据签发与复验。覆盖凭据在原 `CommissioningReleaseCertificate` 上追加冻结的 `coverage` 出具依据（采用声明切片、确认区间、交接件/详情哈希与 base64 交接件）与 `coverageDetail`；旧凭据的历史字节复验永远独立有效，`assessCertificateForCurrentRelease` 则按当前台账判定其能否用于再放行。
- `src/fuzz/adversarialMutator.ts`：内置固定种子确定性畸形字节流变异、任意切块等价性比对与尾随合法哨兵帧恢复回归引擎。
- `src/cli/main.ts`：提供 `ingest`、`inspect`、`transcode`、`fuzz-verify`、`demo`、`coverage-demo`、`coverage-audit` 与 `coverage-verify` 命令行入口。

## 构建、测试与离线验收

使用 Node.js 22+ 与预装的 TypeScript 编译器在离线环境直接执行：

```bash
npm run build
npm test
npm run acceptance
```

命令行常见用法：

```bash
node dist/src/cli/main.js demo
node dist/src/cli/main.js fuzz-verify --seed 20261211 --iterations 48
node dist/src/cli/main.js ingest --store ./runtime-store --cartridge cart-01 --input ./sample.sbx
node dist/src/cli/main.js inspect --store ./runtime-store
node dist/src/cli/main.js transcode --input ./v1.sbx --output ./v2.sbx --to 2
```

## SBR2 停采声明与可核对实测覆盖

记录仪为已排定但最终取消的排料采样保留序号。SBR2 在原有五类帧之外新增第 6 类记录 `STOP_SAMPLING_DECLARATION`（仅 SBR2 位打包载荷承载班长停采区间，v1 保留等长定长表示但不支持班长标识/备注），封签帧通过新标志位 `FLAG_COVERAGE_BINDING (0x04)` 携带 `adoptedDeclarationSeq`，显式绑定该趟封签实际采用的声明版本。

覆盖审计对封签窗口 `[firstSweepSeq, lastSweepSeq]` 做区间代数分区（不在百万序号上逐号循环）：

- `observed`：窗口内 sweep 帧 `recordSeq`，即实际排过料的每条必到排料，凭据 `frameSlices` 可逐条回到卡带字节偏移与 SHA-256；
- `confirmed-stop`：窗口内缺失且被封签采用的有效声明区间覆盖的连续段，每段经 `evidenceIndex` 指向声明原始帧切片；
- `pending-gap`：缺失但没有任何有效采用声明覆盖的缺口，状态 `COVERAGE_GAP_PENDING`，禁止签发正式凭据；
- `conflict` / `COVERAGE_DISPUTE`：声明区间与真实 sweep 序号相交。同卡不相容为 `STOP_DECLARATION_CONFLICT`；若该停采范围已由先前凭据确认、而后续第二张卡的真实排料落入其中，则留下带卡带证据与凭据号的争议，趟次状态为 `COVERAGE_DISPUTE`。旧凭据 `verifyReleaseCertificate` 的历史摘要与原件复验仍返回有效，但其 `assessCertificateForCurrentRelease` 判定 `currentlyReleasable=false`，且不能据此再签发新凭据；重开进程后由卡带重放确定性重建争议。

声明绑定缺失/指向封签后帧、多版本无绑定（`ADOPTION_AMBIGUOUS`）、区间重叠或越出封签窗口等“声明本身缺损”情形统一为 `STOP_DECLARATION_DEFECT`。封签前班长更正以更大 `declarationVersion` 的完整区间集合整体替换旧范围，封签只绑定最终采用版本；被取代的旧声明仍作为历史证据保留。完全没有声明的旧卡继续走原连续封签语义（缺号即 `INCOMPLETE_GAP`，闭合且承诺一致才 `SEALED_RELEASED`），旧凭据结构与复验不变。

百万序号验收叙事可直接运行（合成来件恰为 1,000,000 预留号 + 16 段停采区间，交接件约 132 B、核查详情约 5 KiB，均 ≤ 8 KiB）：

```bash
node dist/src/cli/main.js coverage-demo --work-dir ./runtime-coverage
node dist/src/cli/main.js coverage-audit --store ./runtime-coverage --rig 2602 --pass 77
node dist/src/cli/main.js coverage-verify --store ./runtime-coverage --cert coverage-cert-million-77
```

`coverage-demo` 会在 `<store>/coverage-artifacts/<cert-id>/` 写出审核方可独立解码的 `stop-handoff.bin`（`decodeStopCoverageHandoff`，带 CRC32）与 `coverage-detail.json`；`npm test` 中的 `tests/sbr2-coverage.test.ts` 与 `npm run acceptance` 均包含该场景及更正、待补、缺损、跨卡争议、旧卡兼容的完整回归。
