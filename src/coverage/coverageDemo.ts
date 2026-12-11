import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { CartridgeJournalStore, JournalIntegrityError } from "../cartridge/journalStore.js";
import { decodeStopCoverageHandoff } from "./stopHandoff.js";
import { buildMillionStopCoverageScenario } from "./stopScenario.js";

export interface CoverageDemoOutcome {
  readonly ok: boolean;
  readonly storeDir: string;
  readonly scenario: {
    readonly rigId: number; readonly passId: number;
    readonly reservedCount: number; readonly stopIntervalCount: number;
    readonly sweepCount: number; readonly disputeSweepCount: number;
  };
  readonly artifacts: {
    readonly handoffBytes: number; readonly detailBytes: number;
    readonly limitBytes: number; readonly handoffWithinLimit: boolean; readonly detailWithinLimit: boolean;
    readonly handoffRoundtripIntervals: number;
  };
  readonly firstCard: { readonly status: string; readonly confirmedStopRanges: number; readonly pendingGapRanges: number; readonly conflictRanges: number; readonly observedSequences: number };
  readonly certificate: {
    readonly certificateId: string; readonly verifiedFrameCount: number;
    readonly historicalValidBeforeDispute: boolean; readonly currentReleasableBeforeDispute: boolean;
    readonly artifactPaths?: { readonly handoffPath: string; readonly detailPath: string };
  };
  readonly secondCardDispute: {
    readonly status: string; readonly disputeCount: number;
    readonly historicalValidAfterDispute: boolean; readonly currentReleasableAfterDispute: boolean;
    readonly reissueBlockedReasonCode?: string;
  };
  readonly reopened: { readonly entries: number; readonly historicalValid: boolean; readonly currentReleasable: boolean; readonly status: string };
}

function assertCondition(condition: boolean, message: string): void {
  if (!condition) throw new Error(`覆盖演示验收失败: ${message}`);
}

/**
 * 离线跑通提示词中的完整验收叙事：
 * 百万序号 / 十六段停采 → 凭据与 <=8KiB 交接详情 → 第二张卡相交留争议
 * → 旧凭据历史复验仍有效但不可再放行 → 重开进程后争议依旧。
 */
export function runMillionCoverageDemo(workDir?: string): CoverageDemoOutcome {
  const createdTemp = workDir === undefined;
  const storeDir = workDir !== undefined ? path.resolve(workDir) : fs.mkdtempSync(path.join(os.tmpdir(), "slewbox-coverage-demo-"));
  try {
    const scenario = buildMillionStopCoverageScenario();
    assertCondition(scenario.handoff.length <= 8192, `交接资料 ${scenario.handoff.length}B 超过 8KiB`);
    const handoffRoundtrip = decodeStopCoverageHandoff(scenario.handoff);
    assertCondition(
      handoffRoundtrip.intervals.length === scenario.stopIntervals.length,
      "交接资料往返区间数不一致",
    );

    const store = CartridgeJournalStore.openOrRecover(storeDir);
    const receiptA = store.ingestCartridge("cart-million-stop-a", scenario.cartridgeA);
    const verdictA = receiptA.auditReport.passes.find((p) => p.rigId === scenario.rigId && p.passId === scenario.passId);
    assertCondition(verdictA !== undefined, "未找到百万趟次审计结论");
    assertCondition(verdictA?.status === "SEALED_RELEASED", `第一张卡导入后状态应为 SEALED_RELEASED，实际 ${verdictA?.status}（${verdictA?.statusReasons.join("；")}）`);
    const reportA = store.getCoverageReport(scenario.rigId, scenario.passId);
    assertCondition(reportA?.reconciled === true, "百万场景覆盖分区未闭合");
    assertCondition(reportA?.confirmedStopRanges.length === 16, `应得到 16 段已证实空档，实际 ${reportA?.confirmedStopRanges.length}`);
    assertCondition(reportA?.pendingGapRanges.length === 0, "干净合成来件不应存在待补缺口");
    assertCondition(reportA?.conflictRanges.length === 0, "第一张卡内不应有声明/实测冲突");
    assertCondition(reportA?.observedSeqCount === scenario.expected.sweepCount, "实际排料序号数量不符");

    const certificateId = "coverage-cert-million-77";
    const cert = store.issueReleaseCertificate(certificateId, scenario.rigId, scenario.passId);
    assertCondition(cert.coverage !== undefined && cert.coverageDetail !== undefined, "凭据缺少覆盖依据或核查详情");
    const handoffBytes = cert.coverage?.handoffByteLength ?? scenario.handoff.length;
    const detailBytes = cert.coverage?.detailByteLength ?? 0;
    assertCondition(handoffBytes <= 8192, `凭据绑定交接资料 ${handoffBytes}B 超过 8KiB`);
    assertCondition(detailBytes <= 8192, `核查详情 ${detailBytes}B 超过 8KiB`);

    const verifyBefore = store.verifyReleaseCertificate(certificateId);
    assertCondition(verifyBefore.valid, `凭据原件复验失败: ${verifyBefore.failureReason ?? ""}`);
    const assessBefore = store.assessCertificateForCurrentRelease(certificateId);
    assertCondition(assessBefore.currentlyReleasable === true, "无争议时凭据应可用于当前放行");

    const artifacts = store.writeCoverageArtifacts(certificateId);
    assertCondition(fs.existsSync(artifacts.handoffPath) && fs.existsSync(artifacts.detailPath), "交付资料文件未写出");

    assertCondition(scenario.cartridgeB !== undefined, "第二张争议卡未生成");
    const receiptB = store.ingestCartridge("cart-million-stop-b-dispute", scenario.cartridgeB ?? Buffer.alloc(0));
    const verdictB = receiptB.auditReport.passes.find((p) => p.rigId === scenario.rigId && p.passId === scenario.passId);
    assertCondition(verdictB?.status === "COVERAGE_DISPUTE", `第二张卡后应留下 COVERAGE_DISPUTE，实际 ${verdictB?.status}（${verdictB?.statusReasons.join("；")}）`);
    const disputeCount = verdictB?.coverage?.disputes.filter((d) => d.certificateId === certificateId).length ?? 0;
    assertCondition(disputeCount === scenario.disputeSweeps.length, `争议条数应为 ${scenario.disputeSweeps.length}，实际 ${disputeCount}`);

    const verifyAfter = store.verifyReleaseCertificate(certificateId);
    assertCondition(verifyAfter.valid, `争议后旧凭据历史复验不应失效: ${verifyAfter.failureReason ?? ""}`);
    const assessAfter = store.assessCertificateForCurrentRelease(certificateId);
    assertCondition(assessAfter.historicalValid === true, "旧凭据原出具依据必须保留");
    assertCondition(assessAfter.currentlyReleasable === false, "存在跨卡争议时旧凭据不得作为当前再放行证明");

    let reissueBlockedReasonCode: string | undefined;
    try {
      store.issueReleaseCertificate("coverage-cert-million-77-reissue", scenario.rigId, scenario.passId);
    } catch (err) {
      if (err instanceof JournalIntegrityError) reissueBlockedReasonCode = err.reasonCode;
      else throw err;
    }
    assertCondition(reissueBlockedReasonCode === "PASS_NOT_RELEASABLE", "争议趟次应拒绝签发新凭据");

    const reopened = CartridgeJournalStore.openOrRecover(storeDir);
    const reopenedVerify = reopened.verifyReleaseCertificate(certificateId);
    const reopenedAssess = reopened.assessCertificateForCurrentRelease(certificateId);
    assertCondition(reopenedVerify.valid, "重开后旧凭据复验失败");
    assertCondition(reopenedAssess.currentlyReleasable === false, "重开后争议状态必须确定性重建");
    assertCondition(reopenedAssess.currentStatus === "COVERAGE_DISPUTE", `重开后状态应为 COVERAGE_DISPUTE，实际 ${reopenedAssess.currentStatus}`);

    return {
      ok: true,
      storeDir,
      scenario: {
        rigId: scenario.rigId, passId: scenario.passId,
        reservedCount: scenario.reservedCount, stopIntervalCount: scenario.stopIntervals.length,
        sweepCount: scenario.sweeps.length, disputeSweepCount: scenario.disputeSweeps.length,
      },
      artifacts: {
        handoffBytes, detailBytes, limitBytes: 8192,
        handoffWithinLimit: handoffBytes <= 8192, detailWithinLimit: detailBytes <= 8192,
        handoffRoundtripIntervals: handoffRoundtrip.intervals.length,
      },
      firstCard: {
        status: verdictA?.status ?? "UNKNOWN",
        confirmedStopRanges: reportA?.confirmedStopRanges.length ?? 0,
        pendingGapRanges: reportA?.pendingGapRanges.length ?? 0,
        conflictRanges: reportA?.conflictRanges.length ?? 0,
        observedSequences: reportA?.observedSeqCount ?? 0,
      },
      certificate: {
        certificateId, verifiedFrameCount: verifyBefore.verifiedFrameCount,
        historicalValidBeforeDispute: verifyBefore.valid,
        currentReleasableBeforeDispute: assessBefore.currentlyReleasable,
        artifactPaths: { handoffPath: artifacts.handoffPath, detailPath: artifacts.detailPath },
      },
      secondCardDispute: {
        status: verdictB?.status ?? "UNKNOWN", disputeCount,
        historicalValidAfterDispute: verifyAfter.valid,
        currentReleasableAfterDispute: assessAfter.currentlyReleasable,
        ...(reissueBlockedReasonCode !== undefined ? { reissueBlockedReasonCode } : {}),
      },
      reopened: {
        entries: reopened.getEntries().length,
        historicalValid: reopenedVerify.valid,
        currentReleasable: reopenedAssess.currentlyReleasable,
        status: reopenedAssess.currentStatus ?? "UNKNOWN",
      },
    };
  } finally {
    if (createdTemp) fs.rmSync(storeDir, { recursive: true, force: true });
  }
}
