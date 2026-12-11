import { COVERAGE_DETAIL_LIMIT_BYTES, sha256Hex } from "../types/contracts.js";
import type { PassCoverageReport, CoverageRange, CoverageEvidenceRef, CoverageIssue, CoverageDispute, DeclarationCoverageView } from "./stopCoverage.js";

/**
 * 审核方核查详情（sbr2-coverage-detail-v1）。
 *
 * 与紧凑区间交接件配套：用游程/区间而非逐序号枚举表达百万预留跨度，
 * 16 段停采 + 数十条实测排料时序列化体积远低于 8 KiB。
 * 每条已证实空档通过 evidenceIndex 指向声明卡带证据；每条实测序号的原始
 * 帧切片可在放行凭据 frameSlices 中按 recordSeq 查到同一卡带偏移与哈希。
 */

export interface CoverageSealCommitmentSnapshot {
  readonly sealRecordSeq: number;
  readonly firstSweepSeq: number;
  readonly lastSweepSeq: number;
  readonly expectedSweepCount: number;
  readonly observedSweepCount: number;
  readonly expectedCalibratedMassKg: number;
  readonly observedCalibratedMassKg: number;
  readonly expectedPeakTorqueNm: number;
  readonly observedPeakTorqueNm: number;
  readonly expectedMaskLo: number;
  readonly expectedMaskMid: number;
  readonly expectedMaskHi: number;
  readonly observedMaskLo: number;
  readonly observedMaskMid: number;
  readonly observedMaskHi: number;
  readonly countMatched: boolean;
  readonly massMatched: boolean;
  readonly torqueMatched: boolean;
  readonly maskMatched: boolean;
  readonly allMatched: boolean;
}

export interface CoverageDetailRange {
  readonly kind: CoverageRange["kind"];
  readonly startSeq: number;
  readonly endSeq: number;
  readonly seqCount: number;
  readonly declarationRecordSeq?: number;
  readonly reasonCode?: number;
  readonly evidenceIndex?: number;
}

export interface CoverageDetailDeclaration {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly declarationVersion: number;
  readonly reasonCode: number;
  readonly adopted: boolean;
  readonly superseded: boolean;
  readonly intervals: ReadonlyArray<readonly [number, number]>;
  readonly rawSha256: string;
}

export interface CoverageDetailHandoffRef {
  readonly sha256: string;
  readonly byteLength: number;
}

export interface CoverageVerificationDetail {
  readonly schema: "sbr2-coverage-detail-v1";
  readonly rigId: number;
  readonly passId: number;
  readonly mode: PassCoverageReport["mode"];
  readonly window: { readonly firstSeq: number; readonly lastSeq: number; readonly reservedCount: number };
  readonly counts: {
    readonly observed: number;
    readonly confirmedStop: number;
    readonly pendingGap: number;
    readonly conflict: number;
    readonly disputes: number;
  };
  /** 窗口内实际排过料的全部序号（升序），可与凭据 frameSlices 逐条核对 */
  readonly observedSequences: readonly number[];
  readonly ranges: readonly CoverageDetailRange[];
  readonly declarations: readonly CoverageDetailDeclaration[];
  readonly evidence: readonly CoverageEvidenceRef[];
  readonly issues: readonly CoverageIssue[];
  readonly disputes: readonly CoverageDispute[];
  readonly sealCommitment?: CoverageSealCommitmentSnapshot;
  readonly handoff?: CoverageDetailHandoffRef;
  readonly detailSha256?: string;
}

function toDetailRange(range: CoverageRange): CoverageDetailRange {
  return {
    kind: range.kind, startSeq: range.startSeq, endSeq: range.endSeq, seqCount: range.seqCount,
    ...(range.declarationRecordSeq !== undefined ? { declarationRecordSeq: range.declarationRecordSeq } : {}),
    ...(range.reasonCode !== undefined ? { reasonCode: range.reasonCode } : {}),
    ...(range.evidenceIndex !== undefined ? { evidenceIndex: range.evidenceIndex } : {}),
  };
}

function toDetailDeclaration(view: DeclarationCoverageView): CoverageDetailDeclaration {
  return {
    recordSeq: view.recordSeq, cartridgeId: view.cartridgeId,
    declarationVersion: view.declarationVersion, reasonCode: view.reasonCode,
    adopted: view.adopted, superseded: view.superseded,
    intervals: view.intervals.map((iv) => [iv.startSeq, iv.endSeq] as const),
    rawSha256: view.rawSha256,
  };
}

export interface BuildCoverageDetailOptions {
  readonly sealCommitment?: CoverageSealCommitmentSnapshot;
  readonly handoff?: CoverageDetailHandoffRef;
  /** 是否计算并回填 detailSha256（序列化后自身哈希，供凭据绑定） */
  readonly withSelfDigest?: boolean;
}

export function buildCoverageVerificationDetail(
  report: PassCoverageReport,
  options: BuildCoverageDetailOptions = {},
): CoverageVerificationDetail {
  const allRanges = [
    ...report.observedRanges.map(toDetailRange),
    ...report.confirmedStopRanges.map(toDetailRange),
    ...report.pendingGapRanges.map(toDetailRange),
    ...report.conflictRanges.map(toDetailRange),
  ];
  const detail: CoverageVerificationDetail = {
    schema: "sbr2-coverage-detail-v1",
    rigId: report.rigId,
    passId: report.passId,
    mode: report.mode,
    window: {
      firstSeq: report.windowFirstSeq, lastSeq: report.windowLastSeq, reservedCount: report.reservedSeqCount,
    },
    counts: {
      observed: report.observedSeqCount,
      confirmedStop: report.confirmedStopRanges.reduce((n, r) => n + r.seqCount, 0),
      pendingGap: report.pendingGapRanges.reduce((n, r) => n + r.seqCount, 0),
      conflict: report.conflictSequences.length,
      disputes: report.disputes.length,
    },
    observedSequences: report.observedSequences,
    ranges: allRanges,
    declarations: report.declarations.map(toDetailDeclaration),
    evidence: report.evidence,
    issues: report.issues,
    disputes: report.disputes,
    ...(options.sealCommitment !== undefined ? { sealCommitment: options.sealCommitment } : {}),
    ...(options.handoff !== undefined ? { handoff: options.handoff } : {}),
  };
  if (options.withSelfDigest) {
    return { ...detail, detailSha256: sha256Hex(serializeCoverageDetail(detail)) };
  }
  return detail;
}

/** 紧凑确定性 JSON 序列化（无缩进、键序由构造顺序保证） */
export function serializeCoverageDetail(detail: CoverageVerificationDetail): Buffer {
  return Buffer.from(JSON.stringify(detail), "utf8");
}

export function coverageDetailByteLength(detail: CoverageVerificationDetail): number {
  return serializeCoverageDetail(detail).length;
}

/** 构建并校验核查详情体积上限，返回字节与哈希 */
export function sealCoverageDetailArtifact(detail: CoverageVerificationDetail): {
  readonly bytes: Buffer; readonly sha256: string; readonly byteLength: number; readonly withinLimit: boolean;
} {
  const bytes = serializeCoverageDetail(detail);
  return {
    bytes, sha256: sha256Hex(bytes), byteLength: bytes.length,
    withinLimit: bytes.length <= COVERAGE_DETAIL_LIMIT_BYTES,
  };
}

/** 别名：面向审核方的“核查详情”构建入口 */
export const buildCoverageDetail = buildCoverageVerificationDetail;
