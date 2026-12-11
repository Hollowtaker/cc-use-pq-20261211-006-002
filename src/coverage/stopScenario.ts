import { encodeTelemetryFrame } from "../capsule/envelope.js";
import { computeSectorMaskTriple, ProtocolRevision, RecordKind, SectorCell, StopSamplingInterval } from "../types/contracts.js";
import { encodeStopCoverageHandoff, StopCoverageHandoff } from "./stopHandoff.js";

/**
 * 百万预留采样号 / 十六段停采区间合成来件（确定性，无随机数）。
 *
 * 一趟次封签窗口恰好跨越 reservedCount=1_000_000 个预留排料序号；
 * 16 段长连续空载停采区间把窗口切成 17 个实际排料带，每带放置
 * sweepsPerActiveBand 条真实 sweep 帧。控制帧序号全部落在窗口之外，
 * 避免与采样序号空间冲突。
 */

export interface ScenarioSweepSpec {
  readonly recordSeq: number;
  readonly cells: readonly SectorCell[];
}

export interface MillionStopScenarioOptions {
  readonly rigId?: number;
  readonly passId?: number;
  readonly windowFirstSeq?: number;
  readonly reservedCount?: number;
  readonly stopIntervalCount?: number;
  readonly sweepsPerActiveBand?: number;
  readonly revision?: ProtocolRevision;
  readonly supervisorId?: string;
  readonly reasonCode?: number;
  /** 是否额外生成第二张卡：真实排料落入第 3、第 8 段已确认停采区间 */
  readonly buildDisputeCartridge?: boolean;
}

export interface MillionStopScenario {
  readonly rigId: number;
  readonly passId: number;
  readonly revision: ProtocolRevision;
  readonly windowFirstSeq: number;
  readonly windowLastSeq: number;
  readonly reservedCount: number;
  readonly stopIntervals: readonly StopSamplingInterval[];
  readonly activeBands: readonly StopSamplingInterval[];
  readonly sweeps: readonly ScenarioSweepSpec[];
  readonly calibrationSeq: number;
  readonly declarationSeq: number;
  readonly sealSeq: number;
  readonly cartridgeA: Buffer;
  readonly disputeSweeps: readonly ScenarioSweepSpec[];
  readonly cartridgeB: Buffer | undefined;
  readonly handoff: Buffer;
  readonly handoffView: StopCoverageHandoff;
  readonly expected: {
    readonly sweepCount: number;
    readonly calibratedMassKg: number;
    readonly peakTorqueNm: number;
    readonly maskLo: number; readonly maskMid: number; readonly maskHi: number;
    readonly confirmedStopSeqCount: number;
  };
}

function deterministicCells(sweepIndex: number): SectorCell[] {
  const sectorA = 4 + (sweepIndex % 5);          // 4..8
  const sectorB = 20 + ((sweepIndex * 3) % 40);  // 20..59
  return [
    {
      sectorIndex: sectorA,
      rawDischargeKg: 40_000 + ((sweepIndex * 7919) % 20_000) + sectorA * 100,
      inclinationMdeg: 1_500 + (sweepIndex % 9) * 100,
      driveTorqueNm: 800_000 + ((sweepIndex * 104_729) % 1_500_000),
      crestSettleUm: 12_000 + (sweepIndex % 13) * 1_500,
    },
    {
      sectorIndex: sectorB,
      rawDischargeKg: 42_000 + ((sweepIndex * 6271) % 18_000) + sectorB * 50,
      inclinationMdeg: 1_800 + (sweepIndex % 7) * 120,
      driveTorqueNm: 860_000 + ((sweepIndex * 40_507) % 1_200_000),
      crestSettleUm: 14_000 + (sweepIndex % 11) * 1_200,
    },
  ];
}

export function buildMillionStopCoverageScenario(
  options: MillionStopScenarioOptions = {},
): MillionStopScenario {
  const rigId = options.rigId ?? 2602;
  const passId = options.passId ?? 77;
  const revision: ProtocolRevision = options.revision ?? 2;
  const windowFirstSeq = options.windowFirstSeq ?? 1001;
  const reservedCount = options.reservedCount ?? 1_000_000;
  const stopIntervalCount = options.stopIntervalCount ?? 16;
  const sweepsPerActiveBand = options.sweepsPerActiveBand ?? 1;
  const supervisorId = options.supervisorId ?? "lead-zhao-2026";
  const reasonCode = options.reasonCode ?? 7;
  const buildDisputeCartridge = options.buildDisputeCartridge ?? true;
  const windowLastSeq = windowFirstSeq + reservedCount - 1;

  if (windowLastSeq > 0x7fffffff) throw new Error("窗口终点超出 31 位序号上限");
  if (stopIntervalCount < 1) throw new Error("停采区间数量必须至少为 1");

  // 几何铺陈精确闭合整个百万窗口：
  // 17 个实际排料带（每带 sweepsPerActiveBand 个连续预留号，全部放置真实 sweep）
  // + 16 段长停采区间，二者长度之和恰为 reservedCount，干净来件 pendingGap=0。
  const gapLengths = Array.from({ length: stopIntervalCount + 1 }, () => Math.max(1, sweepsPerActiveBand));
  const totalGapLength = gapLengths.reduce((sum, len) => sum + len, 0);
  const stopBudget = reservedCount - totalGapLength;
  if (stopBudget < stopIntervalCount) throw new Error("预留跨度不足以容纳停采区间");
  const baseStopLength = Math.floor(stopBudget / stopIntervalCount);
  const stopRemainder = stopBudget - baseStopLength * stopIntervalCount;

  const stopIntervals: StopSamplingInterval[] = [];
  const activeBands: StopSamplingInterval[] = [];
  const sweepSeqsByBand: number[][] = [];
  let cursor = windowFirstSeq;
  for (let j = 0; j <= stopIntervalCount; j += 1) {
    const gapLen = gapLengths[j] ?? 1;
    const bandStart = cursor;
    const bandEnd = bandStart + gapLen - 1;
    activeBands.push({ startSeq: bandStart, endSeq: bandEnd });
    const seqs: number[] = [];
    const count = Math.min(sweepsPerActiveBand, gapLen);
    for (let k = 0; k < count; k += 1) {
      // 带宽等于放置数时逐号占用，保证带内没有既非实测也非停采的游离序号
      const offset = count === gapLen
        ? k
        : count === 1
          ? Math.floor(gapLen / 2)
          : Math.min(gapLen - 1, Math.floor(((k + 0.5) * gapLen) / count));
      seqs.push(bandStart + offset);
    }
    sweepSeqsByBand.push(seqs);
    cursor = bandEnd + 1;
    if (j < stopIntervalCount) {
      const stopLen = baseStopLength + (j < stopRemainder ? 1 : 0);
      stopIntervals.push({ startSeq: cursor, endSeq: cursor + stopLen - 1 });
      cursor += stopLen;
    }
  }
  if (cursor !== windowLastSeq + 1) {
    throw new Error(`场景几何未闭合: cursor=${cursor} expected=${windowLastSeq + 1}`);
  }

  const sweeps: ScenarioSweepSpec[] = [];
  let sweepIndex = 0;
  for (const bandSeqs of sweepSeqsByBand) {
    for (const seq of bandSeqs) {
      sweeps.push({ recordSeq: seq, cells: deterministicCells(sweepIndex) });
      sweepIndex += 1;
    }
  }
  sweeps.sort((a, b) => a.recordSeq - b.recordSeq);

  const calibrationSeq = 1;
  const declarationSeq = windowLastSeq + 1;
  const sealSeq = windowLastSeq + 2;

  const calibrationFrame = encodeTelemetryFrame({
    revision, rigId, passId, recordSeq: calibrationSeq,
    payload: {
      kind: RecordKind.CALIBRATION_ANCHOR, anchorEpoch: 2026, scalePermille: 1000, zeroOffsetKg: 0,
      maxSectorLoadKg: 50_000_000, maxCrestSettleUm: 2_000_000,
      ...(revision === 2 ? { noteTag: `rig-${rigId}-cal` } : {}),
    },
  });
  const sweepFrames = sweeps.map((spec) => encodeTelemetryFrame({
    revision, rigId, passId, recordSeq: spec.recordSeq,
    payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: spec.cells },
  }));
  const declarationFrame = encodeTelemetryFrame({
    revision: 2, rigId, passId, recordSeq: declarationSeq,
    payload: {
      kind: RecordKind.STOP_SAMPLING_DECLARATION,
      declarationVersion: 1, reasonCode, intervals: stopIntervals,
      supervisorId, noteTag: "idle-wait-long-reserved-runs",
    },
  });

  let totalMass = 0;
  let peakTorque = 0;
  const sectorSet = new Set<number>();
  for (const spec of sweeps) {
    for (const cell of spec.cells) {
      totalMass += cell.rawDischargeKg;
      peakTorque = Math.max(peakTorque, cell.driveTorqueNm);
      sectorSet.add(cell.sectorIndex);
    }
  }
  const mask = computeSectorMaskTriple([...sectorSet]);
  const sealFrame = encodeTelemetryFrame({
    revision: 2, rigId, passId, recordSeq: sealSeq,
    payload: {
      kind: RecordKind.PASS_SEAL_DIGEST,
      firstSweepSeq: windowFirstSeq, lastSweepSeq: windowLastSeq,
      expectedSweepCount: sweeps.length,
      expectedCalibratedMassKg: totalMass,
      expectedPeakTorqueNm: peakTorque,
      activeSectorMaskLo: mask.lo, activeSectorMaskMid: mask.mid, activeSectorMaskHi: mask.hi,
      adoptedDeclarationSeq: declarationSeq,
      noteTag: "sbr2-coverage-seal",
    },
  });

  const cartridgeA = Buffer.concat([calibrationFrame, ...sweepFrames, declarationFrame, sealFrame]);

  const handoffView: StopCoverageHandoff = {
    schema: "sbr2-stop-handoff-v1",
    rigId, passId, adoptedDeclarationSeq: declarationSeq,
    declarationVersion: 1, reasonCode, supervisorId, intervals: stopIntervals,
  };
  const handoff = encodeStopCoverageHandoff(handoffView);

  const disputeSweeps: ScenarioSweepSpec[] = [];
  let cartridgeB: Buffer | undefined;
  if (buildDisputeCartridge) {
    const targetIndexes = [Math.min(2, stopIntervals.length - 1), Math.min(7, stopIntervals.length - 1)];
    const disputeFrames: Buffer[] = [];
    for (const idx of targetIndexes) {
      const interval = stopIntervals[idx];
      if (interval === undefined) continue;
      const seq = interval.startSeq + 100;
      const cells: SectorCell[] = [{
        sectorIndex: 4 + (idx % 4), rawDischargeKg: 77_777 + idx * 1000,
        inclinationMdeg: 2_100, driveTorqueNm: 990_000 + idx * 10_000, crestSettleUm: 26_000,
      }];
      disputeSweeps.push({ recordSeq: seq, cells });
      disputeFrames.push(encodeTelemetryFrame({
        revision: 2, rigId, passId, recordSeq: seq,
        payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 40, cells },
      }));
    }
    cartridgeB = Buffer.concat(disputeFrames);
  }

  const confirmedStopSeqCount = stopIntervals.reduce((n, iv) => n + (iv.endSeq - iv.startSeq + 1), 0);

  return {
    rigId, passId, revision, windowFirstSeq, windowLastSeq, reservedCount,
    stopIntervals, activeBands, sweeps,
    calibrationSeq, declarationSeq, sealSeq,
    cartridgeA, disputeSweeps, cartridgeB, handoff, handoffView,
    expected: {
      sweepCount: sweeps.length, calibratedMassKg: totalMass, peakTorqueNm: peakTorque,
      maskLo: mask.lo, maskMid: mask.mid, maskHi: mask.hi,
      confirmedStopSeqCount,
    },
  };
}
