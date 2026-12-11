import { computeSectorMaskTriple, TOTAL_SECTORS } from "../types/contracts.js";
import {
  BenchKinematicsLedger, PassAnomalyRecord, PassLedgerState,
  StoredCorruptExposure, StoredSweepRecord, StoredTrimRecord, StrideCoordinateSnapshot,
} from "./kinematicsLedger.js";
import {
  analyzePassCoverage, CoverageCertContextEntry, CoverageIssueCode, PassCoverageReport,
} from "../coverage/stopCoverage.js";
import type { CoverageSealCommitmentSnapshot } from "../coverage/coverageDetail.js";

export type PassVerdictStatus =
  | "SEALED_RELEASED" | "QUARANTINED_CONFLICT" | "UNCALIBRATED_REJECTED"
  | "INCOMPLETE_GAP" | "DIGEST_MISMATCH" | "BENCH_STABILITY_HOLD" | "OPEN_UNSEALED"
  | "COVERAGE_GAP_PENDING" | "STOP_DECLARATION_CONFLICT" | "STOP_DECLARATION_DEFECT"
  | "COVERAGE_DISPUTE";

export interface EvaluatedSweepMetrics {
  readonly calibratedMassBySector: Float64Array;
  readonly peakSettleUmBySector: Int32Array;
  readonly activeSectors: readonly number[];
  readonly totalCalibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly maxAllowedSectorLoadKg: number;
  readonly maxAllowedCrestSettleUm: number;
}

export interface PassAuditVerdict {
  readonly rigId: number; readonly passId: number; readonly strideIndex: number;
  readonly status: PassVerdictStatus; readonly statusReasons: readonly string[];
  readonly observedSweepCount: number; readonly calibratedMassKg: number; readonly peakTorqueNm: number;
  readonly missingSequences: readonly number[]; readonly conflictSequences: readonly number[];
  readonly overloadedSectors: readonly number[]; readonly excessSettleSectors: readonly number[];
  readonly anomalies: readonly PassAnomalyRecord[]; readonly corruptExposures: readonly StoredCorruptExposure[];
  /** SBR2 停采声明覆盖分区报告；无声明的旧趟次为 LEGACY_CONTINUOUS 模式 */
  readonly coverage?: PassCoverageReport;
  /** 封签质量/扇区/峰值承诺与实测的逐项核对快照 */
  readonly sealCommitment?: CoverageSealCommitmentSnapshot;
}

export interface StrideFootprintReport {
  readonly coordinate: StrideCoordinateSnapshot;
  readonly sectorCalibratedMassKg: readonly number[];
  readonly sectorPeakSettleUm: readonly number[];
  readonly overloadedSectors: readonly number[];
  readonly excessSettleSectors: readonly number[];
  readonly releasedPassIds: readonly number[];
  readonly heldPassIds: readonly number[];
}

export interface CommissioningAuditReport {
  readonly passes: readonly PassAuditVerdict[];
  readonly strides: readonly StrideFootprintReport[];
  readonly certifiedReleasedMassKg: number;
  readonly quarantinedConflictMassKg: number;
  readonly stabilityHeldMassKg: number;
  readonly openUnsealedMassKg: number;
  readonly coverageBlockedMassKg: number;
  readonly exactReplayTotal: number;
  readonly crossRevisionEquivalentTotal: number;
  readonly conflictTotal: number;
  readonly corruptSpanTotal: number;
}

export interface AuditLedgerOptions {
  /** 已签发凭据及其封签实际采用的声明序号，用于识别“凭据后跨卡相交”争议 */
  readonly coverageCertificates?: readonly CoverageCertContextEntry[];
}

const COVERAGE_DEFECT_CODES: ReadonlySet<CoverageIssueCode> = new Set<CoverageIssueCode>([
  "ADOPTED_DECLARATION_MISSING",
  "ADOPTED_DECLARATION_AFTER_SEAL",
  "ADOPTION_AMBIGUOUS",
  "NO_ADOPTED_DECLARATION",
  "DECLARATION_INTERVAL_INVALID",
  "DECLARATION_OUTSIDE_WINDOW",
]);

function evaluateSweepSet(sweeps: ReadonlyMap<number, StoredSweepRecord>, trims: readonly StoredTrimRecord[]): EvaluatedSweepMetrics {
  const calibratedMassBySector = new Float64Array(TOTAL_SECTORS);
  const peakSettleUmBySector = new Int32Array(TOTAL_SECTORS);
  const touchedSectors = new Set<number>();
  let totalCalibratedMassKg = 0, peakTorqueNm = 0;
  let maxAllowedSectorLoadKg = Number.POSITIVE_INFINITY, maxAllowedCrestSettleUm = Number.POSITIVE_INFINITY;

  for (const sweepEntry of [...sweeps.values()].sort((a, b) => a.recordSeq - b.recordSeq)) {
    const cal = sweepEntry.calibration;
    const scalePermille = cal !== undefined ? cal.scalePermille : 1000;
    const zeroOffsetKg = cal !== undefined ? cal.zeroOffsetKg : 0;
    if (cal !== undefined) {
      maxAllowedSectorLoadKg = Math.min(maxAllowedSectorLoadKg, cal.maxSectorLoadKg);
      maxAllowedCrestSettleUm = Math.min(maxAllowedCrestSettleUm, cal.maxCrestSettleUm);
    }
    let trimDischargeDelta = 0, trimSettleDelta = 0;
    for (const trim of trims) {
      if (trim.payload.effectiveFromSeq <= sweepEntry.recordSeq && sweepEntry.recordSeq < trim.recordSeq) {
        trimDischargeDelta += trim.payload.deltaDischargeKg;
        trimSettleDelta += trim.payload.deltaSettleUm;
      }
    }
    for (const cell of sweepEntry.payload.cells) {
      touchedSectors.add(cell.sectorIndex);
      const calibratedKg = Math.round((Math.max(0, cell.rawDischargeKg + zeroOffsetKg + trimDischargeDelta) * scalePermille) / 1000);
      const adjustedSettleUm = Math.max(0, cell.crestSettleUm + trimSettleDelta);
      calibratedMassBySector[cell.sectorIndex] = (calibratedMassBySector[cell.sectorIndex] ?? 0) + calibratedKg;
      if (adjustedSettleUm > (peakSettleUmBySector[cell.sectorIndex] ?? 0)) peakSettleUmBySector[cell.sectorIndex] = adjustedSettleUm;
      totalCalibratedMassKg += calibratedKg;
      if (cell.driveTorqueNm > peakTorqueNm) peakTorqueNm = cell.driveTorqueNm;
    }
  }
  return {
    calibratedMassBySector, peakSettleUmBySector, activeSectors: [...touchedSectors].sort((a, b) => a - b),
    totalCalibratedMassKg, peakTorqueNm, maxAllowedSectorLoadKg, maxAllowedCrestSettleUm,
  };
}

function findMissingSequences(pass: PassLedgerState): number[] {
  if (pass.sealFrame === undefined) return [];
  const missing: number[] = [];
  for (let seq = pass.sealFrame.payload.firstSweepSeq; seq <= pass.sealFrame.payload.lastSweepSeq; seq += 1) {
    if (!pass.acceptedSeqs.has(seq)) missing.push(seq);
  }
  return missing;
}

function expandRangeSequences(ranges: readonly { startSeq: number; endSeq: number }[]): number[] {
  const seqs: number[] = [];
  for (const range of ranges) {
    for (let seq = range.startSeq; seq <= range.endSeq; seq += 1) seqs.push(seq);
  }
  return seqs;
}

interface SealCommitmentCheck {
  readonly snapshot: CoverageSealCommitmentSnapshot;
  readonly reasons: string[];
  readonly ok: boolean;
}

function checkSealCommitments(state: PassLedgerState, metrics: EvaluatedSweepMetrics): SealCommitmentCheck {
  const seal = state.sealFrame?.payload;
  if (seal === undefined) throw new Error("checkSealCommitments requires a seal frame");
  const sweepsInWindow = [...state.sweeps.values()]
    .filter((s) => s.recordSeq >= seal.firstSweepSeq && s.recordSeq <= seal.lastSweepSeq);
  const mask = computeSectorMaskTriple(metrics.activeSectors);
  const observedMaskLo = mask.lo >>> 0;
  const observedMaskMid = mask.mid >>> 0;
  const observedMaskHi = mask.hi & 0xff;
  const countMatched = sweepsInWindow.length === seal.expectedSweepCount;
  const massMatched = metrics.totalCalibratedMassKg === seal.expectedCalibratedMassKg;
  const torqueMatched = metrics.peakTorqueNm === seal.expectedPeakTorqueNm;
  const maskMatched = observedMaskLo === (seal.activeSectorMaskLo >>> 0)
    && observedMaskMid === (seal.activeSectorMaskMid >>> 0)
    && observedMaskHi === (seal.activeSectorMaskHi & 0xff);
  const reasons: string[] = [];
  if (!countMatched) reasons.push(`排料帧数 ${sweepsInWindow.length} 与封签 ${seal.expectedSweepCount} 不符`);
  if (!massMatched) reasons.push(`标定质量 ${metrics.totalCalibratedMassKg}kg 与封签 ${seal.expectedCalibratedMassKg}kg 不符`);
  if (!torqueMatched) reasons.push(`峰值扭矩 ${metrics.peakTorqueNm}Nm 与封签 ${seal.expectedPeakTorqueNm}Nm 不符`);
  if (!maskMatched) reasons.push("活跃扇区 72 位掩码与封签不一致");
  return {
    ok: countMatched && massMatched && torqueMatched && maskMatched,
    reasons,
    snapshot: {
      sealRecordSeq: state.sealFrame?.recordSeq ?? 0,
      firstSweepSeq: seal.firstSweepSeq, lastSweepSeq: seal.lastSweepSeq,
      expectedSweepCount: seal.expectedSweepCount, observedSweepCount: sweepsInWindow.length,
      expectedCalibratedMassKg: seal.expectedCalibratedMassKg, observedCalibratedMassKg: metrics.totalCalibratedMassKg,
      expectedPeakTorqueNm: seal.expectedPeakTorqueNm, observedPeakTorqueNm: metrics.peakTorqueNm,
      expectedMaskLo: seal.activeSectorMaskLo >>> 0, expectedMaskMid: seal.activeSectorMaskMid >>> 0, expectedMaskHi: seal.activeSectorMaskHi & 0xff,
      observedMaskLo, observedMaskMid, observedMaskHi,
      countMatched, massMatched, torqueMatched, maskMatched,
      allMatched: countMatched && massMatched && torqueMatched && maskMatched,
    },
  };
}

export class PassAuditor {
  public auditLedger(ledger: BenchKinematicsLedger, options: AuditLedgerOptions = {}): CommissioningAuditReport {
    const preliminary: Array<{
      readonly state: PassLedgerState; readonly metrics: EvaluatedSweepMetrics;
      status: PassVerdictStatus; readonly reasons: string[]; readonly missingSeqs: number[];
      readonly coverage?: PassCoverageReport; readonly commitment?: CoverageSealCommitmentSnapshot;
    }> = [];

    for (const state of ledger.getPassStates()) {
      const metrics = evaluateSweepSet(state.sweeps, state.trims);
      const reasons: string[] = [];
      const evidenceResolver = (rigId: number, passId: number, seq: number) => {
        const occurrences = ledger.getRecordOccurrences(rigId, passId, seq);
        const primary = occurrences.find((o) => o.disposition === "PRIMARY_ACCEPTED") ?? occurrences[0];
        if (primary === undefined) return undefined;
        return {
          cartridgeId: primary.cartridgeId, recordSeq: seq, startOffset: primary.startOffset, endOffset: primary.endOffset,
          rawSha256: primary.rawSha256, semanticDigest: primary.semanticDigest,
        };
      };
      const coverage = analyzePassCoverage(state, {
        certificates: options.coverageCertificates,
        resolveSweepEvidence: evidenceResolver,
      });
      let status: PassVerdictStatus;
      let missingSeqs: number[];
      let commitment: CoverageSealCommitmentSnapshot | undefined;

      if (state.quarantinedConflict) {
        status = "QUARANTINED_CONFLICT";
        reasons.push(`检测到同序号篡改或重复封签冲突: [${[...state.conflictSeqs].sort((a, b) => a - b).join(", ")}]`);
        missingSeqs = findMissingSequences(state);
      } else if (state.anomalies.some((a) => a.code === "UNCALIBRATED_SWEEP")) {
        status = "UNCALIBRATED_REJECTED";
        reasons.push("存在未绑定标定基准的回转排料记录");
        missingSeqs = findMissingSequences(state);
      } else if (state.sealFrame === undefined) {
        status = "OPEN_UNSEALED";
        reasons.push("尚未收到趟次封签摘要帧");
        missingSeqs = [];
      } else if (coverage.hasDeclarationScope) {
        missingSeqs = expandRangeSequences(coverage.pendingGapRanges);
        const certifiedDisputes = coverage.disputes.filter((d) => d.certificateId !== undefined);
        const defectIssues = coverage.issues.filter((i) => COVERAGE_DEFECT_CODES.has(i.code));
        if (certifiedDisputes.length > 0) {
          status = "COVERAGE_DISPUTE";
          reasons.push(
            `跨卡覆盖争议：第二张及后续卡带的 ${certifiedDisputes.length} 条真实排料序号与已确认停采范围相交，争议已留痕；`
            + "已发凭据保留原出具依据与原件复验效力，但不可作为当前再放行的证明",
          );
          for (const dispute of certifiedDisputes) {
            reasons.push(
              `争议序号 #${dispute.sweepSeq}（卡带 ${dispute.sweepEvidence.cartridgeId} 偏移 ${dispute.sweepEvidence.startOffset}-${dispute.sweepEvidence.endOffset}）`
              + `落入声明 #${dispute.declarationRecordSeq} 停采区间 [${dispute.declaredInterval.startSeq}..${dispute.declaredInterval.endSeq}]`
              + `；原凭据 ${dispute.certificateId ?? ""}`,
            );
          }
        } else if (defectIssues.length > 0) {
          status = "STOP_DECLARATION_DEFECT";
          reasons.push(...defectIssues.map((i) => i.message));
        } else if (coverage.conflictRanges.length > 0) {
          status = "STOP_DECLARATION_CONFLICT";
          reasons.push(...coverage.issues.filter((i) => i.code === "DECLARATION_MEASURE_CONFLICT").map((i) => i.message));
          for (const range of coverage.conflictRanges) {
            reasons.push(`不相容区间: [${range.startSeq}..${range.endSeq}] 与声明 #${range.declarationRecordSeq ?? "?"} 的停采范围相交`);
          }
        } else if (coverage.pendingGapRanges.length > 0) {
          status = "COVERAGE_GAP_PENDING";
          reasons.push(...coverage.issues.filter((i) => i.code === "UNCOVERED_GAP").map((i) => i.message));
        } else {
          const check = checkSealCommitments(state, metrics);
          commitment = check.snapshot;
          if (!check.ok) {
            status = "DIGEST_MISMATCH";
            reasons.push(...check.reasons);
          } else {
            status = "SEALED_RELEASED";
            reasons.push("停采覆盖分区闭合：全部缺失序号均由封签实际采用的有效声明区间证实，封签质量/扇区/峰值承诺核对一致");
          }
        }
      } else {
        const legacyMissing = findMissingSequences(state);
        missingSeqs = legacyMissing;
        if (legacyMissing.length > 0) {
          status = "INCOMPLETE_GAP";
          reasons.push(`封签序号区间缺失记录: [${legacyMissing.join(", ")}]`);
        } else {
          const check = checkSealCommitments(state, metrics);
          commitment = check.snapshot;
          if (!check.ok) {
            status = "DIGEST_MISMATCH";
            reasons.push(...check.reasons);
          } else {
            status = "SEALED_RELEASED";
          }
        }
      }
      preliminary.push({ state, metrics, status, reasons, missingSeqs, coverage, commitment });
    }

    const strideAccumulators = new Map<string, {
      readonly coordinate: StrideCoordinateSnapshot; readonly massBySector: number[]; readonly peakSettleBySector: number[];
      maxLoadLimit: number; maxSettleLimit: number; readonly releasedPasses: number[]; readonly heldPasses: number[];
    }>();
    const verdicts: PassAuditVerdict[] = [];
    let certifiedReleasedMassKg = 0, quarantinedConflictMassKg = 0, stabilityHeldMassKg = 0;
    let openUnsealedMassKg = 0, coverageBlockedMassKg = 0;

    for (const item of preliminary) {
      const { state, metrics } = item;
      const sKey = `${state.rigId}:${state.strideIndex}`;
      let strideAcc = strideAccumulators.get(sKey);
      if (strideAcc === undefined) {
        strideAcc = {
          coordinate: ledger.getStrideSnapshot(state.rigId, state.strideIndex),
          massBySector: new Array<number>(TOTAL_SECTORS).fill(0), peakSettleBySector: new Array<number>(TOTAL_SECTORS).fill(0),
          maxLoadLimit: Number.POSITIVE_INFINITY, maxSettleLimit: Number.POSITIVE_INFINITY, releasedPasses: [], heldPasses: [],
        };
        strideAccumulators.set(sKey, strideAcc);
      }

      const overloadedSectors: number[] = [];
      const excessSettleSectors: number[] = [];
      if (item.status === "SEALED_RELEASED") {
        const effLoadLimit = Math.min(strideAcc.maxLoadLimit, metrics.maxAllowedSectorLoadKg);
        const effSettleLimit = Math.min(strideAcc.maxSettleLimit, metrics.maxAllowedCrestSettleUm);
        for (let s = 0; s < TOTAL_SECTORS; s += 1) {
          if ((strideAcc.massBySector[s] ?? 0) + (metrics.calibratedMassBySector[s] ?? 0) > effLoadLimit) overloadedSectors.push(s);
          if (Math.max(strideAcc.peakSettleBySector[s] ?? 0, metrics.peakSettleUmBySector[s] ?? 0) > effSettleLimit) excessSettleSectors.push(s);
        }
        if (overloadedSectors.length > 0 || excessSettleSectors.length > 0) {
          item.status = "BENCH_STABILITY_HOLD";
          if (overloadedSectors.length > 0) item.reasons.push(`扇区堆存超限: [${overloadedSectors.join(", ")}]`);
          if (excessSettleSectors.length > 0) item.reasons.push(`坡顶沉降超限: [${excessSettleSectors.join(", ")}]`);
          strideAcc.heldPasses.push(state.passId);
          stabilityHeldMassKg += metrics.totalCalibratedMassKg;
        } else {
          strideAcc.maxLoadLimit = effLoadLimit;
          strideAcc.maxSettleLimit = effSettleLimit;
          for (let s = 0; s < TOTAL_SECTORS; s += 1) {
            strideAcc.massBySector[s] = (strideAcc.massBySector[s] ?? 0) + (metrics.calibratedMassBySector[s] ?? 0);
            strideAcc.peakSettleBySector[s] = Math.max(strideAcc.peakSettleBySector[s] ?? 0, metrics.peakSettleUmBySector[s] ?? 0);
          }
          strideAcc.releasedPasses.push(state.passId);
          certifiedReleasedMassKg += metrics.totalCalibratedMassKg;
        }
      } else if (item.status === "QUARANTINED_CONFLICT") {
        quarantinedConflictMassKg += metrics.totalCalibratedMassKg;
      } else if (item.status === "OPEN_UNSEALED") {
        openUnsealedMassKg += metrics.totalCalibratedMassKg;
      } else if (
        item.status === "COVERAGE_GAP_PENDING"
        || item.status === "STOP_DECLARATION_CONFLICT"
        || item.status === "STOP_DECLARATION_DEFECT"
        || item.status === "COVERAGE_DISPUTE"
      ) {
        coverageBlockedMassKg += metrics.totalCalibratedMassKg;
      }

      verdicts.push({
        rigId: state.rigId, passId: state.passId, strideIndex: state.strideIndex,
        status: item.status, statusReasons: item.reasons, observedSweepCount: state.sweeps.size,
        calibratedMassKg: metrics.totalCalibratedMassKg, peakTorqueNm: metrics.peakTorqueNm,
        missingSequences: item.missingSeqs, conflictSequences: [...state.conflictSeqs].sort((a, b) => a - b),
        overloadedSectors, excessSettleSectors, anomalies: [...state.anomalies], corruptExposures: [...state.corruptExposures],
        ...(item.coverage !== undefined ? { coverage: item.coverage } : {}),
        ...(item.commitment !== undefined ? { sealCommitment: item.commitment } : {}),
      });
    }

    const strides: StrideFootprintReport[] = [...strideAccumulators.values()]
      .sort((a, b) => (a.coordinate.rigId !== b.coordinate.rigId ? a.coordinate.rigId - b.coordinate.rigId : a.coordinate.strideIndex - b.coordinate.strideIndex))
      .map((acc) => ({
        coordinate: acc.coordinate, sectorCalibratedMassKg: acc.massBySector, sectorPeakSettleUm: acc.peakSettleBySector,
        overloadedSectors: acc.massBySector.flatMap((m, idx) => (m > acc.maxLoadLimit ? [idx] : [])),
        excessSettleSectors: acc.peakSettleBySector.flatMap((v, idx) => (v > acc.maxSettleLimit ? [idx] : [])),
        releasedPassIds: acc.releasedPasses, heldPassIds: acc.heldPasses,
      }));

    const dedup = ledger.getDeduplicationCounters();
    return {
      passes: verdicts, strides, certifiedReleasedMassKg, quarantinedConflictMassKg,
      stabilityHeldMassKg, openUnsealedMassKg, coverageBlockedMassKg,
      exactReplayTotal: dedup.exactReplayTotal,
      crossRevisionEquivalentTotal: dedup.crossRevisionEquivalentTotal,
      conflictTotal: dedup.conflictTotal, corruptSpanTotal: ledger.getAllCorruptSpans().length,
    };
  }
}
