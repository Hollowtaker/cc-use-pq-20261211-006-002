/**
 * SBR2 停采声明与实测覆盖范围交付子系统。
 *
 * - stopHandoff：百万序号/十六段场景下 <=8 KiB 的紧凑停采编解码交接资料；
 * - stopCoverage：窗口区间代数分区、采用声明解析、冲突与跨卡争议分析；
 * - coverageDetail：审核方核查详情（同样受 8 KiB 交付上限约束）。
 */
import { analyzePassCoverage } from "./stopCoverage.js";

export {
  STOP_HANDOFF_MAGIC, STOP_HANDOFF_SCHEMA, STOP_HANDOFF_MAX_BYTES,
  encodeStopCoverageHandoff, decodeStopCoverageHandoff,
  encodeStopDeclarationHandoff, decodeStopDeclarationHandoff,
} from "./stopHandoff.js";
export type { StopCoverageHandoff } from "./stopHandoff.js";

export {
  intervalLength, mergeIntervals, complementOfRuns, analyzePassCoverage,
  summarizeRanges, summarizeSeqs, coverageBlockReasons,
} from "./stopCoverage.js";
/** 常见命名别名 */
export const analyzeCoverage = analyzePassCoverage;
export const buildPassCoverageReport = analyzePassCoverage;
export const evaluateStopCoverage = analyzePassCoverage;
export type {
  CoverageMode, CoverageRangeKind, CoverageRange, CoverageEvidenceRef,
  CoverageIssueCode, CoverageIssue, CoverageDispute, DeclarationCoverageView,
  CoverageCertContextEntry, CoverageAnalysisContext, CoverageSweepEvidenceResolver,
  PassCoverageReport,
} from "./stopCoverage.js";

export {
  buildCoverageVerificationDetail, serializeCoverageDetail,
  coverageDetailByteLength, sealCoverageDetailArtifact, buildCoverageDetail,
} from "./coverageDetail.js";
export type {
  CoverageSealCommitmentSnapshot, CoverageDetailRange, CoverageDetailDeclaration,
  CoverageDetailHandoffRef, CoverageVerificationDetail, BuildCoverageDetailOptions,
} from "./coverageDetail.js";
