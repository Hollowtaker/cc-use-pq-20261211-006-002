import type { PassLedgerState, StoredStopDeclaration } from "../bench/kinematicsLedger.js";
import type {
  PassSealDigestPayload, StopSamplingInterval, StopSamplingDeclarationPayload,
} from "../types/contracts.js";

/**
 * SBR2 封签实测覆盖范围分析。
 *
 * 封签窗口 [firstSweepSeq, lastSweepSeq] 是记录仪为一趟次保留的必到排料序号宇宙；
 * 窗口内的 sweep 帧 recordSeq 是“实际排过料”的序号；班长停采声明的闭区间是
 * “主动取消且有卡带证据”的连续空档。三者做区间代数分区，绝不按百万序号逐号循环：
 *
 *   reserved = observed ∪ confirmedStop ∪ pendingGap（互不相交）
 *
 * - confirmedStop：缺失且被封签实际采用的有效停采区间覆盖（已证实空档）；
 * - pendingGap：缺失且没有任何有效停采区间覆盖（仍待补的缺口）；
 * - conflict：停采区间与真实 sweep 序号相交（声明与实测不相容 / 跨卡争议）。
 */

export type CoverageMode = "DECLARED_COVERAGE" | "LEGACY_CONTINUOUS";

export type CoverageRangeKind = "observed" | "confirmed-stop" | "pending-gap" | "conflict";

export interface CoverageRange {
  readonly kind: CoverageRangeKind;
  readonly startSeq: number;
  readonly endSeq: number;
  readonly seqCount: number;
  /** confirmed-stop / conflict 区间对应的停采声明帧 recordSeq */
  readonly declarationRecordSeq?: number;
  readonly reasonCode?: number;
  /** 该区间背后的声明卡带证据下标（指向 PassCoverageReport.evidence） */
  readonly evidenceIndex?: number;
}

export interface CoverageEvidenceRef {
  readonly cartridgeId: string;
  readonly recordSeq: number;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
}

export type CoverageIssueCode =
  | "ADOPTED_DECLARATION_MISSING"
  | "ADOPTED_DECLARATION_AFTER_SEAL"
  | "ADOPTION_AMBIGUOUS"
  | "NO_ADOPTED_DECLARATION"
  | "DECLARATION_INTERVAL_INVALID"
  | "DECLARATION_OUTSIDE_WINDOW"
  | "DECLARATION_MEASURE_CONFLICT"
  | "UNCOVERED_GAP";

export interface CoverageIssue {
  readonly code: CoverageIssueCode;
  readonly message: string;
  readonly startSeq?: number;
  readonly endSeq?: number;
  readonly declarationRecordSeq?: number;
}

export interface CoverageDispute {
  /** 争议所涉的停采声明帧序号与区间 */
  readonly declarationRecordSeq: number;
  readonly reasonCode: number;
  readonly declaredInterval: StopSamplingInterval;
  /** 落入已确认停采范围的真实排料序号 */
  readonly sweepSeq: number;
  readonly sweepEvidence: CoverageEvidenceRef;
  readonly declarationEvidence: CoverageEvidenceRef;
  /** 若该停采范围已被某张凭据确认，则记录凭据号（原凭据保留但不可再放行） */
  readonly certificateId?: string;
}

export interface DeclarationCoverageView {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly declarationVersion: number;
  readonly reasonCode: number;
  readonly supervisorId?: string;
  readonly intervals: readonly StopSamplingInterval[];
  readonly rawSha256: string;
  readonly semanticDigest: string;
  readonly adopted: boolean;
  /** 被封签采用的版本；更正后的旧声明仅作历史证据保留 */
  readonly superseded: boolean;
}

export interface CoverageCertContextEntry {
  readonly certificateId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly adoptedDeclarationSeq: number;
}

export interface CoverageAnalysisContext {
  readonly certificates?: readonly CoverageCertContextEntry[];
  /** 由台账提供的主证据解析器（按 rig/pass/seq 取 PRIMARY_ACCEPTED  occurrence） */
  readonly resolveSweepEvidence?: CoverageSweepEvidenceResolver;
}

export type CoverageSweepEvidenceResolver = (
  rigId: number, passId: number, recordSeq: number,
) => CoverageEvidenceRef | undefined;

export interface PassCoverageReport {
  readonly rigId: number;
  readonly passId: number;
  readonly mode: CoverageMode;
  readonly windowFirstSeq: number;
  readonly windowLastSeq: number;
  readonly reservedSeqCount: number;
  readonly observedSeqCount: number;
  /** 窗口内实际排料序号（升序，即每一条必到排料） */
  readonly observedSequences: readonly number[];
  /** 实际排料序号的连续游程压缩表示 */
  readonly observedRanges: readonly CoverageRange[];
  readonly declarations: readonly DeclarationCoverageView[];
  readonly adoptedDeclaration?: DeclarationCoverageView;
  /** 已证实空档（采用声明覆盖的缺失连续区间） */
  readonly confirmedStopRanges: readonly CoverageRange[];
  /** 仍待补的缺口（无声明覆盖的缺失连续区间） */
  readonly pendingGapRanges: readonly CoverageRange[];
  /** 声明与实测相交的冲突区间 */
  readonly conflictRanges: readonly CoverageRange[];
  /** 冲突序号展开（实际收到的越界排料） */
  readonly conflictSequences: readonly number[];
  readonly issues: readonly CoverageIssue[];
  readonly disputes: readonly CoverageDispute[];
  /** 去重后的声明卡带证据（range.evidenceIndex 指向此处） */
  readonly evidence: readonly CoverageEvidenceRef[];
  /** 全部分区闭合且无缺陷/冲突/待补缺口时为 true */
  readonly reconciled: boolean;
  readonly hasDeclarationScope: boolean;
}

export const intervalLength = (iv: StopSamplingInterval): number => iv.endSeq - iv.startSeq + 1;

/** 合并相交或相邻区间，返回按起点排序的规范并集 */
export function mergeIntervals(intervals: readonly StopSamplingInterval[]): StopSamplingInterval[] {
  const sorted = [...intervals].sort((a, b) => a.startSeq - b.startSeq || a.endSeq - b.endSeq);
  const merged: StopSamplingInterval[] = [];
  for (const iv of sorted) {
    const last = merged[merged.length - 1];
    if (last !== undefined && iv.startSeq <= last.endSeq + 1) {
      merged[merged.length - 1] = { startSeq: last.startSeq, endSeq: Math.max(last.endSeq, iv.endSeq) };
    } else {
      merged.push({ startSeq: iv.startSeq, endSeq: iv.endSeq });
    }
  }
  return merged;
}

/** 求 [L,R] 内未被游程覆盖的互补区间 */
export function complementOfRuns(
  left: number, right: number, runs: readonly StopSamplingInterval[],
): StopSamplingInterval[] {
  const out: StopSamplingInterval[] = [];
  let cursor = left;
  for (const run of [...runs].sort((a, b) => a.startSeq - b.startSeq)) {
    if (run.endSeq < cursor) continue;
    if (run.startSeq > cursor) out.push({ startSeq: cursor, endSeq: Math.min(run.startSeq - 1, right) });
    cursor = Math.max(cursor, run.endSeq + 1);
    if (cursor > right) break;
  }
  if (cursor <= right) out.push({ startSeq: cursor, endSeq: right });
  return out;
}

/** 把一个缺失区间按声明覆盖切分为 covered / uncovered 两段集合 */
function splitByCoverage(
  missing: StopSamplingInterval, covers: readonly StopSamplingInterval[],
): { covered: StopSamplingInterval[]; uncovered: StopSamplingInterval[] } {
  // 先把声明覆盖裁剪到本缺失区间并求并集，避免“落在区间外的覆盖”产生伪缺口
  const clipped = mergeIntervals(
    covers
      .map((cover) => ({
        startSeq: Math.max(cover.startSeq, missing.startSeq),
        endSeq: Math.min(cover.endSeq, missing.endSeq),
      }))
      .filter((piece) => piece.startSeq <= piece.endSeq),
  );
  const covered: StopSamplingInterval[] = [];
  const uncovered: StopSamplingInterval[] = [];
  let cursor = missing.startSeq;
  for (const piece of clipped) {
    if (piece.startSeq > cursor) uncovered.push({ startSeq: cursor, endSeq: piece.startSeq - 1 });
    covered.push(piece);
    cursor = piece.endSeq + 1;
  }
  if (cursor <= missing.endSeq) uncovered.push({ startSeq: cursor, endSeq: missing.endSeq });
  return { covered, uncovered };
}

function toEvidenceRef(decl: StoredStopDeclaration): CoverageEvidenceRef {
  return {
    cartridgeId: decl.cartridgeId, recordSeq: decl.recordSeq,
    startOffset: decl.frame.startOffset, endOffset: decl.frame.endOffset,
    rawSha256: decl.frame.rawSha256, semanticDigest: decl.frame.semanticDigest,
  };
}

function shapeValid(intervals: readonly StopSamplingInterval[]): boolean {
  let prevEnd = 0;
  for (const iv of intervals) {
    if (!Number.isInteger(iv.startSeq) || !Number.isInteger(iv.endSeq) || iv.startSeq < 1 || iv.endSeq < iv.startSeq) return false;
    if (iv.startSeq <= prevEnd) return false;
    prevEnd = iv.endSeq;
  }
  return true;
}

interface AdoptionResolution {
  readonly adopted?: StoredStopDeclaration;
  readonly issues: CoverageIssue[];
}

function resolveAdoption(
  state: PassLedgerState,
  seal: PassSealDigestPayload,
  declarations: readonly StoredStopDeclaration[],
): AdoptionResolution {
  const issues: CoverageIssue[] = [];
  const bindingSeq = seal.adoptedDeclarationSeq;
  if (bindingSeq !== undefined) {
    const bound = declarations.find((d) => d.recordSeq === bindingSeq);
    if (bound === undefined) {
      issues.push({
        code: "ADOPTED_DECLARATION_MISSING",
        message: `封签绑定的停采声明帧 #${bindingSeq} 在台账中不存在或未被接受，声明依据缺损`,
        declarationRecordSeq: bindingSeq,
      });
      return { issues };
    }
    if (state.sealFrame !== undefined && bound.recordSeq >= state.sealFrame.recordSeq) {
      issues.push({
        code: "ADOPTED_DECLARATION_AFTER_SEAL",
        message: `封签采用的停采声明 #${bound.recordSeq} 不早于封签帧 #${state.sealFrame.recordSeq}`,
        declarationRecordSeq: bound.recordSeq,
      });
    }
    return { adopted: bound, issues };
  }
  const beforeSeal = declarations.filter((d) => state.sealFrame === undefined || d.recordSeq < state.sealFrame.recordSeq);
  if (beforeSeal.length === 1) return { adopted: beforeSeal[0], issues };
  if (beforeSeal.length === 0 && declarations.length > 0) {
    issues.push({ code: "NO_ADOPTED_DECLARATION", message: "存在停采声明但没有任何声明早于封签，封签未表明实际采用范围" });
  } else if (beforeSeal.length > 1) {
    issues.push({
      code: "ADOPTION_AMBIGUOUS",
      message: `封签未绑定停采声明且封签前存在 ${beforeSeal.length} 份声明版本，无法确定封签实际采用的范围: [${beforeSeal.map((d) => d.recordSeq).join(", ")}]`,
    });
  }
  return { issues };
}

/**
 * 计算一趟封签的实测覆盖报告。纯函数 + 可选证据解析器，不修改台账。
 */
export function analyzePassCoverage(
  state: PassLedgerState,
  context: CoverageAnalysisContext = {},
): PassCoverageReport {
  const sealFrame = state.sealFrame;
  const seal = sealFrame?.payload;
  const declarations = [...state.declarations].sort((a, b) => a.recordSeq - b.recordSeq);
  const hasDeclarationScope = declarations.length > 0 || seal?.adoptedDeclarationSeq !== undefined;

  const windowFirstSeq = seal?.firstSweepSeq ?? 0;
  const windowLastSeq = seal?.lastSweepSeq ?? 0;
  const windowValid = seal !== undefined
    && Number.isInteger(windowFirstSeq) && Number.isInteger(windowLastSeq)
    && windowFirstSeq >= 1 && windowLastSeq >= windowFirstSeq;

  const observedSequences = [...state.sweeps.keys()]
    .filter((seq) => windowValid && seq >= windowFirstSeq && seq <= windowLastSeq)
    .sort((a, b) => a - b);

  // 实际排料序号的连续游程
  const observedRanges: CoverageRange[] = [];
  for (const seq of observedSequences) {
    const last = observedRanges[observedRanges.length - 1];
    if (last !== undefined && last.endSeq + 1 === seq) {
      observedRanges[observedRanges.length - 1] = { ...last, endSeq: seq, seqCount: last.seqCount + 1 };
    } else {
      observedRanges.push({ kind: "observed", startSeq: seq, endSeq: seq, seqCount: 1 });
    }
  }

  const evidence: CoverageEvidenceRef[] = [];
  const evidenceIndexByDecl = new Map<number, number>();
  const pushEvidence = (ref: CoverageEvidenceRef): number => {
    const existing = evidence.findIndex((e) => e.cartridgeId === ref.cartridgeId && e.recordSeq === ref.recordSeq && e.startOffset === ref.startOffset);
    if (existing >= 0) return existing;
    evidence.push(ref);
    return evidence.length - 1;
  };
  for (const decl of declarations) {
    evidenceIndexByDecl.set(decl.recordSeq, pushEvidence(toEvidenceRef(decl)));
  }

  const declarationViews: DeclarationCoverageView[] = declarations.map((d) => ({
    recordSeq: d.recordSeq, cartridgeId: d.cartridgeId,
    declarationVersion: d.payload.declarationVersion, reasonCode: d.payload.reasonCode,
    ...(d.payload.supervisorId !== undefined ? { supervisorId: d.payload.supervisorId } : {}),
    intervals: d.payload.intervals, rawSha256: d.frame.rawSha256, semanticDigest: d.frame.semanticDigest,
    adopted: false, superseded: false,
  }));

  if (!hasDeclarationScope || seal === undefined || !windowValid) {
    return {
      rigId: state.rigId, passId: state.passId, mode: "LEGACY_CONTINUOUS",
      windowFirstSeq, windowLastSeq,
      reservedSeqCount: windowValid ? windowLastSeq - windowFirstSeq + 1 : 0,
      observedSeqCount: observedSequences.length, observedSequences, observedRanges,
      declarations: declarationViews,
      confirmedStopRanges: [], pendingGapRanges: [], conflictRanges: [], conflictSequences: [],
      issues: [], disputes: [], evidence, reconciled: false, hasDeclarationScope: false,
    };
  }

  const issues: CoverageIssue[] = [];
  const adoption = resolveAdoption(state, seal, declarations);
  issues.push(...adoption.issues);
  const adoptedDecl = adoption.adopted;
  const adoptedViewIndex = adoptedDecl !== undefined
    ? declarationViews.findIndex((v) => v.recordSeq === adoptedDecl.recordSeq)
    : -1;
  if (adoptedViewIndex >= 0) declarationViews[adoptedViewIndex] = { ...declarationViews[adoptedViewIndex], adopted: true };
  // 其余版本视为被更正取代的历史声明（仍保留卡带证据）
  for (let i = 0; i < declarationViews.length; i += 1) {
    if (i !== adoptedViewIndex) declarationViews[i] = { ...declarationViews[i], superseded: adoptedDecl !== undefined };
  }

  const confirmedStopRanges: CoverageRange[] = [];
  const pendingGapRanges: CoverageRange[] = [];
  const conflictRanges: CoverageRange[] = [];
  const conflictSequences: number[] = [];
  const disputes: CoverageDispute[] = [];

  if (adoptedDecl !== undefined) {
    const payload: StopSamplingDeclarationPayload = adoptedDecl.payload;
    const evidenceIndex = evidenceIndexByDecl.get(adoptedDecl.recordSeq) ?? 0;

    if (!shapeValid(payload.intervals)) {
      issues.push({
        code: "DECLARATION_INTERVAL_INVALID",
        message: `封签采用的停采声明 #${adoptedDecl.recordSeq} 区间形状缺损（重叠/倒退/越界）`,
        declarationRecordSeq: adoptedDecl.recordSeq,
      });
    }
    for (const iv of payload.intervals) {
      if (iv.startSeq < windowFirstSeq || iv.endSeq > windowLastSeq) {
        issues.push({
          code: "DECLARATION_OUTSIDE_WINDOW",
          message: `停采区间 [${iv.startSeq}, ${iv.endSeq}] 越出封签窗口 [${windowFirstSeq}, ${windowLastSeq}]，声明与封签范围不相容`,
          startSeq: iv.startSeq, endSeq: iv.endSeq, declarationRecordSeq: adoptedDecl.recordSeq,
        });
      }
    }

    const insideWindowIntervals = payload.intervals
      .map((iv) => ({ startSeq: Math.max(iv.startSeq, windowFirstSeq), endSeq: Math.min(iv.endSeq, windowLastSeq) }))
      .filter((iv) => iv.startSeq <= iv.endSeq);

    // 1) 声明 ∩ 实际排料 = 不相容冲突（按连续序号游程聚合成区间，逐序号留证）
    const certContext = (context.certificates ?? []).find(
      (c) => c.rigId === state.rigId && c.passId === state.passId && c.adoptedDeclarationSeq === adoptedDecl.recordSeq,
    );
    for (const iv of payload.intervals) {
      const hitSeqs = observedSequences.filter((seq) => seq >= iv.startSeq && seq <= iv.endSeq);
      if (hitSeqs.length === 0) continue;
      // 将命中序号切成连续游程，每个游程只产出一条 conflictRange
      const runs: Array<{ startSeq: number; endSeq: number; seqs: number[] }> = [];
      for (const seq of hitSeqs) {
        const lastRun = runs[runs.length - 1];
        if (lastRun !== undefined && seq === lastRun.endSeq + 1) {
          lastRun.endSeq = seq;
          lastRun.seqs.push(seq);
        } else {
          runs.push({ startSeq: seq, endSeq: seq, seqs: [seq] });
        }
      }
      for (const run of runs) {
        conflictRanges.push({
          kind: "conflict", startSeq: run.startSeq, endSeq: run.endSeq, seqCount: run.seqs.length,
          declarationRecordSeq: adoptedDecl.recordSeq, reasonCode: payload.reasonCode, evidenceIndex,
        });
        for (const seq of run.seqs) {
          conflictSequences.push(seq);
          const sweepEvidence = context.resolveSweepEvidence?.(state.rigId, state.passId, seq);
          if (sweepEvidence !== undefined) {
            disputes.push({
              declarationRecordSeq: adoptedDecl.recordSeq, reasonCode: payload.reasonCode, declaredInterval: iv,
              sweepSeq: seq, sweepEvidence, declarationEvidence: toEvidenceRef(adoptedDecl),
              ...(certContext !== undefined ? { certificateId: certContext.certificateId } : {}),
            });
          }
        }
      }
    }
    if (conflictRanges.length > 0) {
      issues.push({
        code: "DECLARATION_MEASURE_CONFLICT",
        message: `停采声明 #${adoptedDecl.recordSeq} 的取消区间内出现 ${conflictSequences.length} 条真实排料序号 [${summarizeSeqs(conflictSequences)}]，声明与实测不相容`,
        declarationRecordSeq: adoptedDecl.recordSeq,
      });
    }

    // 2) 封签窗口内的缺失集合（窗口 − 实际排料游程）
    const missingRanges = complementOfRuns(windowFirstSeq, windowLastSeq, observedRanges);
    for (const missing of missingRanges) {
      const { covered, uncovered } = splitByCoverage(missing, insideWindowIntervals);
      for (const piece of mergeIntervals(covered)) {
        confirmedStopRanges.push({
          kind: "confirmed-stop", startSeq: piece.startSeq, endSeq: piece.endSeq, seqCount: intervalLength(piece),
          declarationRecordSeq: adoptedDecl.recordSeq, reasonCode: payload.reasonCode, evidenceIndex,
        });
      }
      for (const piece of uncovered) {
        pendingGapRanges.push({
          kind: "pending-gap", startSeq: piece.startSeq, endSeq: piece.endSeq, seqCount: intervalLength(piece),
        });
      }
    }
    if (pendingGapRanges.length > 0) {
      issues.push({
        code: "UNCOVERED_GAP",
        message: `封签窗口内仍有 ${pendingGapRanges.reduce((n, r) => n + r.seqCount, 0)} 个预留序号未被停采声明覆盖: ${summarizeRanges(pendingGapRanges)}`,
      });
    }
  }

  const reconciled = adoptedDecl !== undefined
    && issues.length === 0
    && conflictRanges.length === 0
    && pendingGapRanges.length === 0;

  return {
    rigId: state.rigId, passId: state.passId, mode: "DECLARED_COVERAGE",
    windowFirstSeq, windowLastSeq, reservedSeqCount: windowLastSeq - windowFirstSeq + 1,
    observedSeqCount: observedSequences.length, observedSequences, observedRanges,
    declarations: declarationViews,
    ...(adoptedViewIndex >= 0 && declarationViews[adoptedViewIndex] !== undefined
      ? { adoptedDeclaration: declarationViews[adoptedViewIndex] }
      : {}),
    confirmedStopRanges, pendingGapRanges, conflictRanges, conflictSequences,
    issues, disputes, evidence, reconciled, hasDeclarationScope: true,
  };
}

export function summarizeRanges(ranges: readonly { startSeq: number; endSeq: number }[], maxItems = 24): string {
  if (ranges.length === 0) return "";
  const head = ranges.slice(0, maxItems).map((r) => (r.startSeq === r.endSeq ? `#${r.startSeq}` : `[${r.startSeq}..${r.endSeq}]`)).join(", ");
  return ranges.length > maxItems ? `${head}（+${ranges.length - maxItems} 段）` : head;
}

export function summarizeSeqs(seqs: readonly number[], maxItems = 24): string {
  if (seqs.length === 0) return "";
  const head = seqs.slice(0, maxItems).join(", ");
  return seqs.length > maxItems ? `${head}（+${seqs.length - maxItems} 条）` : head;
}

/** 覆盖闸门：返回阻断原因（空数组表示覆盖层面可进入封签承诺核对） */
export function coverageBlockReasons(report: PassCoverageReport): string[] {
  return report.issues.map((issue) => issue.message);
}
