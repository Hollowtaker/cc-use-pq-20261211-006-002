import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BitWriter } from "../src/bitpack/bitcursor.js";
import { decodeRecordPayload, encodeRecordPayload } from "../src/bitpack/riceSectorCodec.js";
import { encodeTelemetryFrame, decodeSingleFrameAt } from "../src/capsule/envelope.js";
import { scanTelemetryBuffer } from "../src/capsule/streamScanner.js";
import { CartridgeJournalStore, JournalIntegrityError } from "../src/cartridge/journalStore.js";
import { runCli } from "../src/cli/main.js";
import { buildMillionStopCoverageScenario } from "../src/coverage/stopScenario.js";
import {
  analyzePassCoverage,
  encodeStopCoverageHandoff,
  decodeStopCoverageHandoff,
} from "../src/coverage/index.js";
import { serializeCoverageDetail } from "../src/coverage/coverageDetail.js";
import { sealArbitrarySbr2Payload } from "../src/fuzz/adversarialMutator.js";
import {
  CodecFaultError, COVERAGE_DETAIL_LIMIT_BYTES, COVERAGE_HANDOFF_LIMIT_BYTES,
  FLAG_BITPACK_RICE, FLAG_COVERAGE_BINDING, RecordKind,
  sha256Hex, StopSamplingDeclarationPayload, StopSamplingInterval,
} from "../src/types/contracts.js";

function tempStoreDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "sbr2-coverage-test-"));
}

function cell(sectorIndex: number, rawDischargeKg: number, driveTorqueNm = 1_000_000) {
  return {
    sectorIndex, rawDischargeKg, inclinationMdeg: 2_000, driveTorqueNm, crestSettleUm: 20_000,
  };
}

function calibrationFrame(rigId: number, passId: number, recordSeq = 1) {
  return encodeTelemetryFrame({
    revision: 2, rigId, passId, recordSeq,
    payload: {
      kind: RecordKind.CALIBRATION_ANCHOR, anchorEpoch: 2026, scalePermille: 1000, zeroOffsetKg: 0,
      maxSectorLoadKg: 50_000_000, maxCrestSettleUm: 2_000_000,
    },
  });
}

function stopFrame(rigId: number, passId: number, recordSeq: number, payload: Omit<StopSamplingDeclarationPayload, "kind">, revision: 1 | 2 = 2) {
  return encodeTelemetryFrame({
    revision, rigId, passId, recordSeq,
    payload: { kind: RecordKind.STOP_SAMPLING_DECLARATION, ...payload },
  });
}

interface SealInput {
  firstSweepSeq: number; lastSweepSeq: number; expectedSweepCount: number;
  expectedCalibratedMassKg: number; expectedPeakTorqueNm: number;
  activeSectorMaskLo?: number; activeSectorMaskMid?: number; activeSectorMaskHi?: number;
  adoptedDeclarationSeq?: number;
}

function sealFrame(rigId: number, passId: number, recordSeq: number, seal: SealInput) {
  return encodeTelemetryFrame({
    revision: 2, rigId, passId, recordSeq,
    payload: {
      kind: RecordKind.PASS_SEAL_DIGEST,
      activeSectorMaskLo: 0, activeSectorMaskMid: 0, activeSectorMaskHi: 0,
      ...seal,
    },
  });
}

describe("SBR2 停采声明紧凑编解码与 8KiB 交接资料", () => {
  it("十六段跨百万序号区间的声明帧与独立交接件精确往返且均不超过 8 KiB", () => {
    const intervals: StopSamplingInterval[] = [
      { startSeq: 100_001, endSeq: 162_496 },
      { startSeq: 162_498, endSeq: 224_993 },
      { startSeq: 224_995, endSeq: 287_490 },
      { startSeq: 287_492, endSeq: 349_987 },
      { startSeq: 349_989, endSeq: 412_484 },
      { startSeq: 412_486, endSeq: 474_981 },
      { startSeq: 474_983, endSeq: 537_478 },
      { startSeq: 537_480, endSeq: 599_975 },
      { startSeq: 599_977, endSeq: 662_472 },
      { startSeq: 662_474, endSeq: 724_969 },
      { startSeq: 724_971, endSeq: 787_466 },
      { startSeq: 787_468, endSeq: 849_963 },
      { startSeq: 849_965, endSeq: 912_460 },
      { startSeq: 912_462, endSeq: 974_957 },
      { startSeq: 974_959, endSeq: 999_998 },
      { startSeq: 999_999, endSeq: 1_000_000 },
    ];
    const payload: StopSamplingDeclarationPayload = {
      kind: RecordKind.STOP_SAMPLING_DECLARATION,
      declarationVersion: 1, reasonCode: 7, intervals, supervisorId: "lead-zhao", noteTag: "idle-long-runs",
    };
    const encoded = encodeRecordPayload(2, payload, 900_000);
    assert.ok(encoded.bytes.length <= COVERAGE_HANDOFF_LIMIT_BYTES);
    assert.equal(encoded.declaredLogicalUnits, 16);
    const decoded = decodeRecordPayload(2, RecordKind.STOP_SAMPLING_DECLARATION, encoded.flags, encoded.bytes, 16, 900_000);
    assert.deepEqual(decoded, payload);

    const frame = encodeTelemetryFrame({ revision: 2, rigId: 2602, passId: 77, recordSeq: 1_001_001, payload });
    const decodedFrame = decodeSingleFrameAt(frame, 0);
    assert.equal(decodedFrame.kind, RecordKind.STOP_SAMPLING_DECLARATION);
    assert.deepEqual((decodedFrame.payload as StopSamplingDeclarationPayload).intervals, intervals);

    const handoff = encodeStopCoverageHandoff({
      rigId: 2602, passId: 77, adoptedDeclarationSeq: 1_001_001,
      declarationVersion: 1, reasonCode: 7, supervisorId: "lead-zhao", intervals,
    });
    assert.ok(handoff.length <= COVERAGE_HANDOFF_LIMIT_BYTES, `handoff ${handoff.length}`);
    const handoffBack = decodeStopCoverageHandoff(handoff);
    assert.equal(handoffBack.intervals.length, 16);
    assert.deepEqual(handoffBack.intervals, intervals);
    assert.equal(handoffBack.adoptedDeclarationSeq, 1_001_001);

    const tampered = Buffer.from(handoff);
    tampered[10] = ((tampered[10] ?? 0) ^ 0xff) & 0xff;
    assert.throws(() => decodeStopCoverageHandoff(tampered), (err: unknown) => err instanceof CodecFaultError);
  });

  it("v1 定长停采声明同样可逆，v1 封签携带覆盖绑定时被拒绝降级", () => {
    const intervals: StopSamplingInterval[] = [{ startSeq: 11, endSeq: 99 }];
    const frame = stopFrame(301, 1, 200, { declarationVersion: 1, reasonCode: 3, intervals }, 1);
    const decoded = decodeSingleFrameAt(frame, 0);
    assert.equal(decoded.revision, 1);
    assert.deepEqual((decoded.payload as StopSamplingDeclarationPayload).intervals, intervals);

    assert.throws(
      () => encodeTelemetryFrame({
        revision: 1, rigId: 301, passId: 1, recordSeq: 201,
        payload: {
          kind: RecordKind.PASS_SEAL_DIGEST,
          firstSweepSeq: 10, lastSweepSeq: 100, expectedSweepCount: 1,
          expectedCalibratedMassKg: 1, expectedPeakTorqueNm: 1,
          activeSectorMaskLo: 0, activeSectorMaskMid: 0, activeSectorMaskHi: 0,
          adoptedDeclarationSeq: 200,
        },
      }),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "PRECISION_LOSS_DOWNGRADE",
    );
  });

  it("封签覆盖绑定以新标志位编码并可独立解码，旧封签帧标志保持 0x01", () => {
    const bound = sealFrame(302, 2, 201, {
      firstSweepSeq: 10, lastSweepSeq: 100, expectedSweepCount: 1,
      expectedCalibratedMassKg: 1, expectedPeakTorqueNm: 1, adoptedDeclarationSeq: 200,
    });
    assert.equal(bound[6] & FLAG_COVERAGE_BINDING, FLAG_COVERAGE_BINDING);
    const decoded = decodeSingleFrameAt(bound, 0);
    assert.equal((decoded.payload as { adoptedDeclarationSeq?: number }).adoptedDeclarationSeq, 200);

    const legacySeal = encodeTelemetryFrame({
      revision: 2, rigId: 302, passId: 3, recordSeq: 5,
      payload: {
        kind: RecordKind.PASS_SEAL_DIGEST, firstSweepSeq: 2, lastSweepSeq: 3, expectedSweepCount: 2,
        expectedCalibratedMassKg: 0, expectedPeakTorqueNm: 0,
        activeSectorMaskLo: 0, activeSectorMaskMid: 0, activeSectorMaskHi: 0,
      },
    });
    assert.equal(legacySeal[6] & FLAG_COVERAGE_BINDING, 0);
    assert.equal(legacySeal[6] & FLAG_BITPACK_RICE, FLAG_BITPACK_RICE);
  });

  it("编码入口拒绝重叠区间；线上伪造重叠帧被扫描器记录为 STOP_INTERVAL_INVALID 坏区", () => {
    assert.throws(
      () => encodeTelemetryFrame({
        revision: 2, rigId: 1, passId: 1, recordSeq: 9,
        payload: {
          kind: RecordKind.STOP_SAMPLING_DECLARATION,
          declarationVersion: 1, reasonCode: 7,
          intervals: [
            { startSeq: 100, endSeq: 200 },
            { startSeq: 150, endSeq: 250 },
          ],
        },
      }),
      (err: unknown) => err instanceof CodecFaultError && err.faultCode === "STOP_INTERVAL_INVALID",
    );

    const writer = new BitWriter();
    writer.writeBits(1, 16); // declarationVersion
    writer.writeBits(7, 4);   // reasonCode
    writer.writeBits(100, 31); writer.writeBits(200, 31);
    writer.writeBits(150, 31); writer.writeBits(250, 31); // 与上一段重叠/倒退
    writer.writeBit(0);       // 无 supervisor
    const crafted = sealArbitrarySbr2Payload(
      RecordKind.STOP_SAMPLING_DECLARATION, 2, writer.toBuffer(), FLAG_BITPACK_RICE, 1, 1, 9,
    );
    const scan = scanTelemetryBuffer(crafted, { recover: true });
    assert.equal(scan.frames.length, 0);
    assert.equal(scan.corruptSpans.length, 1);
    assert.equal(scan.corruptSpans[0]?.faultCode, "STOP_INTERVAL_INVALID");
  });
});

describe("百万预留号 / 十六段停采合成来件的可核对覆盖交付", () => {
  it("凭据区分 16 段已证实空档、0 待补缺口与 17 条实测序号，两件资料均 <=8KiB 且可回溯原始卡带", () => {
    const dir = tempStoreDir();
    try {
      const scenario = buildMillionStopCoverageScenario({ sweepsPerActiveBand: 1 });
      assert.equal(scenario.reservedCount, 1_000_000);
      assert.equal(scenario.stopIntervals.length, 16);
      assert.ok(scenario.handoff.length <= COVERAGE_HANDOFF_LIMIT_BYTES);

      const store = CartridgeJournalStore.openOrRecover(dir);
      const receipt = store.ingestCartridge("cart-million-a", scenario.cartridgeA);
      const verdict = receipt.auditReport.passes.find((p) => p.passId === scenario.passId);
      assert.equal(verdict?.status, "SEALED_RELEASED", verdict?.statusReasons.join("；"));
      const report = store.getCoverageReport(scenario.rigId, scenario.passId);
      assert.ok(report !== undefined);
      if (report === undefined) throw new Error("coverage report missing");
      const cov = report;
      assert.equal(cov.mode, "DECLARED_COVERAGE");
      assert.equal(cov.reconciled, true);
      assert.equal(cov.confirmedStopRanges.length, 16);
      assert.equal(cov.pendingGapRanges.length, 0);
      assert.equal(cov.conflictRanges.length, 0);
      assert.equal(cov.observedSeqCount, 17);
      assert.equal(cov.reservedSeqCount, 1_000_000);
      const confirmedCount = cov.confirmedStopRanges.reduce((n, r) => n + r.seqCount, 0);
      assert.equal(confirmedCount + cov.observedSeqCount, 1_000_000);
      assert.equal(cov.adoptedDeclaration?.recordSeq, scenario.declarationSeq);

      const cert = store.issueReleaseCertificate("cert-million-1", scenario.rigId, scenario.passId);
      assert.ok(cert.coverage !== undefined);
      assert.ok(cert.coverageDetail !== undefined);
      assert.ok((cert.coverage?.handoffByteLength ?? 0) <= COVERAGE_HANDOFF_LIMIT_BYTES);
      assert.ok((cert.coverage?.detailByteLength ?? 0) <= COVERAGE_DETAIL_LIMIT_BYTES);
      const detailBytes = serializeCoverageDetail(cert.coverageDetail);
      assert.ok(detailBytes.length <= COVERAGE_DETAIL_LIMIT_BYTES, `detail ${detailBytes.length}`);
      assert.equal(verdict?.sealCommitment?.allMatched, true);
      assert.equal(cert.calibratedMassKg, scenario.expected.calibratedMassKg);
      assert.equal(cert.peakTorqueNm, scenario.expected.peakTorqueNm);

      const verified = store.verifyReleaseCertificate("cert-million-1");
      assert.equal(verified.valid, true, verified.failureReason);
      assert.equal(verified.verifiedFrameCount, 20);

      const entries = store.getEntries();
      for (const range of cov.confirmedStopRanges) {
        const ref = cov.evidence[range.evidenceIndex ?? 0];
        assert.ok(ref !== undefined);
        if (ref === undefined) throw new Error("evidence ref missing");
        const entry = entries.find((e) => e.cartridgeId === ref.cartridgeId);
        assert.ok(entry !== undefined);
        const blob = fs.readFileSync(path.join(dir, entry?.blobRelativePath ?? ""));
        const slice = blob.subarray(ref.startOffset, ref.endOffset);
        assert.equal(sha256Hex(slice), ref.rawSha256);
        const frame = decodeSingleFrameAt(slice, 0, ref.startOffset);
        assert.equal(frame.kind, RecordKind.STOP_SAMPLING_DECLARATION);
        assert.equal((frame.payload as StopSamplingDeclarationPayload).intervals.length, 16);
      }
      for (const seq of cov.observedSequences) {
        const sliceRef = cert.frameSlices.find((s) => s.recordSeq === seq);
        assert.ok(sliceRef !== undefined, `实测序号 #${seq} 缺少凭据切片`);
        const entry = entries.find((e) => e.cartridgeId === sliceRef?.cartridgeId);
        const blob = fs.readFileSync(path.join(dir, entry?.blobRelativePath ?? ""));
        const frame = decodeSingleFrameAt(blob.subarray(sliceRef?.startOffset ?? 0, sliceRef?.endOffset ?? 0));
        assert.equal(frame.kind, RecordKind.SLEW_SECTOR_SWEEP);
        assert.equal(frame.recordSeq, seq);
      }

      const artifacts = store.writeCoverageArtifacts("cert-million-1");
      const detailOnDisk = JSON.parse(fs.readFileSync(artifacts.detailPath, "utf8")) as {
        counts: Record<string, number>;
      };
      assert.equal(detailOnDisk.counts.confirmedStop, confirmedCount);
      assert.equal(detailOnDisk.counts.pendingGap, 0);
      assert.ok(fs.statSync(artifacts.handoffPath).size <= 8192);
      const handoffOnDisk = decodeStopCoverageHandoff(fs.readFileSync(artifacts.handoffPath));
      assert.equal(handoffOnDisk.intervals.length, 16);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("coverage-demo CLI 子命令以退出码 0 跑通百万场景、争议与重开重建并落盘资料", () => {
    const dir = tempStoreDir();
    try {
      const code = runCli(["coverage-demo", "--work-dir", dir]);
      assert.equal(code, 0);
      const store = CartridgeJournalStore.openOrRecover(dir);
      const assessment = store.assessCertificateForCurrentRelease("coverage-cert-million-77");
      assert.equal(assessment.historicalValid, true);
      assert.equal(assessment.currentlyReleasable, false);
      assert.equal(assessment.currentStatus, "COVERAGE_DISPUTE");
      assert.equal(assessment.disputes.length, 2);
      assert.equal(store.getEntries().length, 2);
      assert.equal(
        fs.existsSync(path.join(dir, "coverage-artifacts", "coverage-cert-million-77", "coverage-detail.json")),
        true,
      );
      assert.equal(
        fs.existsSync(path.join(dir, "coverage-artifacts", "coverage-cert-million-77", "stop-handoff.bin")),
        true,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("覆盖闸门：待补缺口、声明不相容、声明缺损与更正采用", () => {
  interface SmallFixture {
    readonly buffer: Buffer; readonly rigId: number; readonly passId: number;
  }

  function smallReconciledCartridge(overrides?: {
    declarationIntervals?: StopSamplingInterval[];
    bindingSeq?: number;
    omitDeclaration?: boolean;
    implicitAdoption?: boolean;
    extraSweeps?: { seq: number; sector?: number; mass?: number }[];
    declarationRecordSeq?: number;
    declarationVersion?: number;
    sealRecordSeq?: number;
  }): SmallFixture {
    const rigId = 900, passId = 1;
    const declSeq = overrides?.declarationRecordSeq ?? 200;
    const sealSeq = overrides?.sealRecordSeq ?? 201;
    const intervals = overrides?.declarationIntervals ?? [{ startSeq: 11, endSeq: 99 }];
    const extra = overrides?.extraSweeps ?? [];
    const baseSweeps = [
      { seq: 10, sector: 4, mass: 100_000, torque: 1_000_000 },
      { seq: 100, sector: 5, mass: 200_000, torque: 2_000_000 },
    ];
    const allSweeps = [...baseSweeps, ...extra.map((e) => ({
      seq: e.seq, sector: e.sector ?? 6, mass: e.mass ?? 50_000, torque: 1_200_000,
    }))].sort((a, b) => a.seq - b.seq);
    const frames: Buffer[] = [calibrationFrame(rigId, passId, 1)];
    for (const s of allSweeps) {
      frames.push(encodeTelemetryFrame({
        revision: 2, rigId, passId, recordSeq: s.seq,
        payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(s.sector, s.mass, s.torque)] },
      }));
    }
    if (!overrides?.omitDeclaration) {
      frames.push(stopFrame(rigId, passId, declSeq, {
        declarationVersion: overrides?.declarationVersion ?? 1, reasonCode: 5, intervals,
      }));
    }
    const mass = allSweeps.reduce((n, s) => n + s.mass, 0);
    const peak = Math.max(...allSweeps.map((s) => s.torque));
    const sectors = [...new Set(allSweeps.map((s) => s.sector))].sort((a, b) => a - b);
    let maskLo = 0;
    for (const s of sectors) maskLo |= 1 << s;
    frames.push(sealFrame(rigId, passId, sealSeq, {
      firstSweepSeq: 10, lastSweepSeq: 100, expectedSweepCount: allSweeps.length,
      expectedCalibratedMassKg: mass, expectedPeakTorqueNm: peak,
      activeSectorMaskLo: maskLo >>> 0,
      ...(overrides?.bindingSeq !== undefined ? { adoptedDeclarationSeq: overrides.bindingSeq }
        : !overrides?.omitDeclaration && !overrides?.implicitAdoption ? { adoptedDeclarationSeq: declSeq } : {}),
    }));
    return { buffer: Buffer.concat(frames), rigId, passId };
  }

  it("声明未覆盖全部缺口时判定 COVERAGE_GAP_PENDING 并拒绝签发凭据", () => {
    const dir = tempStoreDir();
    try {
      const store = CartridgeJournalStore.openOrRecover(dir);
      const fixture = smallReconciledCartridge({ declarationIntervals: [{ startSeq: 11, endSeq: 40 }] });
      store.ingestCartridge("cart-pending", fixture.buffer);
      const verdict = store.auditCurrentState().passes[0];
      assert.equal(verdict?.status, "COVERAGE_GAP_PENDING");
      assert.deepEqual(
        verdict?.coverage?.pendingGapRanges.map((r) => [r.startSeq, r.endSeq]),
        [[41, 99]],
      );
      assert.equal(verdict?.missingSequences.length, 59);
      assert.throws(
        () => store.issueReleaseCertificate("cert-pending", fixture.rigId, fixture.passId),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("停采区间与同卡真实排料相交时判定声明与实测不相容，禁止放行", () => {
    const dir = tempStoreDir();
    try {
      const store = CartridgeJournalStore.openOrRecover(dir);
      const fixture = smallReconciledCartridge({ declarationIntervals: [{ startSeq: 11, endSeq: 100 }] });
      store.ingestCartridge("cart-conflict", fixture.buffer);
      const verdict = store.auditCurrentState().passes[0];
      assert.equal(verdict?.status, "STOP_DECLARATION_CONFLICT");
      assert.deepEqual(verdict?.coverage?.conflictSequences, [100]);
      assert.equal(verdict?.coverage?.conflictRanges.length, 1);
      assert.deepEqual(
        verdict?.coverage?.conflictRanges.map((r) => [r.startSeq, r.endSeq]),
        [[100, 100]],
      );
      assert.equal(verdict?.coverage?.disputes[0]?.sweepEvidence.cartridgeId, "cart-conflict");
      assert.throws(
        () => store.issueReleaseCertificate("cert-conflict", fixture.rigId, fixture.passId),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("封签绑定的声明帧缺失或区间越出窗口时判定声明缺损", () => {
    const dir1 = tempStoreDir();
    try {
      const store = CartridgeJournalStore.openOrRecover(dir1);
      const fixture = smallReconciledCartridge({ omitDeclaration: true, bindingSeq: 200 });
      store.ingestCartridge("cart-missing-decl", fixture.buffer);
      const verdict = store.auditCurrentState().passes[0];
      assert.equal(verdict?.status, "STOP_DECLARATION_DEFECT");
      assert.ok(verdict?.statusReasons.some((r) => r.includes("不存在")));
    } finally {
      fs.rmSync(dir1, { recursive: true, force: true });
    }

    const dir2 = tempStoreDir();
    try {
      const store = CartridgeJournalStore.openOrRecover(dir2);
      const fixture = smallReconciledCartridge({ declarationIntervals: [{ startSeq: 90, endSeq: 150 }] });
      store.ingestCartridge("cart-oob-decl", fixture.buffer);
      const verdict = store.auditCurrentState().passes[0];
      assert.equal(verdict?.status, "STOP_DECLARATION_DEFECT");
      assert.ok(verdict?.coverage?.issues.some((i) => i.code === "DECLARATION_OUTSIDE_WINDOW"));
    } finally {
      fs.rmSync(dir2, { recursive: true, force: true });
    }
  });

  it("封签未显式绑定时唯一的封签前声明按默认采用；存在多份声明版本且无绑定则声明缺损", () => {
    const dir1 = tempStoreDir();
    try {
      const store = CartridgeJournalStore.openOrRecover(dir1);
      const fixture = smallReconciledCartridge({ implicitAdoption: true });
      store.ingestCartridge("cart-implicit-unique", fixture.buffer);
      const verdict = store.auditCurrentState().passes[0];
      assert.equal(verdict?.status, "SEALED_RELEASED", verdict?.statusReasons.join("；"));
      assert.equal(verdict?.coverage?.adoptedDeclaration?.recordSeq, 200);
      assert.equal(store.issueReleaseCertificate("cert-implicit", fixture.rigId, fixture.passId).coverage !== undefined, true);
    } finally {
      fs.rmSync(dir1, { recursive: true, force: true });
    }

    const dir2 = tempStoreDir();
    try {
      const rigId = 901, passId = 3;
      const store = CartridgeJournalStore.openOrRecover(dir2);
      const archive = Buffer.concat([
        calibrationFrame(rigId, passId, 1),
        encodeTelemetryFrame({
          revision: 2, rigId, passId, recordSeq: 10,
          payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(4, 100_000, 1_000_000)] },
        }),
        encodeTelemetryFrame({
          revision: 2, rigId, passId, recordSeq: 100,
          payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(5, 200_000, 2_000_000)] },
        }),
        stopFrame(rigId, passId, 200, { declarationVersion: 1, reasonCode: 5, intervals: [{ startSeq: 11, endSeq: 99 }] }),
        stopFrame(rigId, passId, 202, { declarationVersion: 2, reasonCode: 5, intervals: [{ startSeq: 11, endSeq: 99 }] }),
        sealFrame(rigId, passId, 203, {
          firstSweepSeq: 10, lastSweepSeq: 100, expectedSweepCount: 2,
          expectedCalibratedMassKg: 300_000, expectedPeakTorqueNm: 2_000_000,
          activeSectorMaskLo: (1 << 4) | (1 << 5),
        }),
      ]);
      store.ingestCartridge("cart-ambiguous", archive);
      const verdict = store.auditCurrentState().passes[0];
      assert.equal(verdict?.status, "STOP_DECLARATION_DEFECT");
      assert.ok(verdict?.coverage?.issues.some((i) => i.code === "ADOPTION_AMBIGUOUS"));
      assert.throws(
        () => store.issueReleaseCertificate("cert-ambiguous", rigId, passId),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
    } finally {
      fs.rmSync(dir2, { recursive: true, force: true });
    }
  });

  it("封签前班长更正范围重新启用一段：确认空档以封签实际采用的 D2 为准，D1 保留为被取代证据", () => {
    const dir = tempStoreDir();
    try {
      const rigId = 910, passId = 2;
      const store = CartridgeJournalStore.openOrRecover(dir);

      const cartA = Buffer.concat([
        calibrationFrame(rigId, passId, 1),
        encodeTelemetryFrame({
          revision: 2, rigId, passId, recordSeq: 10,
          payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(4, 100_000, 1_000_000)] },
        }),
        encodeTelemetryFrame({
          revision: 2, rigId, passId, recordSeq: 100,
          payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(5, 200_000, 2_000_000)] },
        }),
        stopFrame(rigId, passId, 200, {
          declarationVersion: 1, reasonCode: 6,
          intervals: [{ startSeq: 11, endSeq: 39 }, { startSeq: 40, endSeq: 42 }, { startSeq: 43, endSeq: 99 }],
        }),
      ]);
      store.ingestCartridge("cart-correction-d1", cartA);
      assert.equal(store.auditCurrentState().passes[0]?.status, "OPEN_UNSEALED");

      const reenabled = [40, 41, 42].map((seq, idx) => encodeTelemetryFrame({
        revision: 2, rigId, passId, recordSeq: seq,
        payload: {
          kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45,
          cells: [cell(10 + idx, 30_000 + idx * 1000, 1_100_000 + idx * 10_000)],
        },
      }));
      const d2 = stopFrame(rigId, passId, 202, {
        declarationVersion: 2, reasonCode: 6,
        intervals: [{ startSeq: 11, endSeq: 39 }, { startSeq: 43, endSeq: 99 }],
        supervisorId: "lead-zhao-v2",
      });
      const seal = sealFrame(rigId, passId, 203, {
        firstSweepSeq: 10, lastSweepSeq: 100, expectedSweepCount: 5,
        expectedCalibratedMassKg: 100_000 + 200_000 + 30_000 + 31_000 + 32_000,
        expectedPeakTorqueNm: 2_000_000,
        activeSectorMaskLo: (1 << 4) | (1 << 5) | (1 << 10) | (1 << 11) | (1 << 12),
        adoptedDeclarationSeq: 202,
      });
      store.ingestCartridge("cart-correction-d2-seal", Buffer.concat([...reenabled, d2, seal]));

      const report = store.getCoverageReport(rigId, passId);
      assert.equal(report?.reconciled, true);
      assert.equal(report?.adoptedDeclaration?.recordSeq, 202);
      assert.equal(report?.adoptedDeclaration?.declarationVersion, 2);
      const d1View = report?.declarations.find((d) => d.recordSeq === 200);
      assert.equal(d1View?.adopted, false);
      assert.equal(d1View?.superseded, true);
      assert.deepEqual(
        report?.confirmedStopRanges.map((r) => [r.startSeq, r.endSeq]),
        [[11, 39], [43, 99]],
      );
      assert.equal(report?.pendingGapRanges.length, 0);
      assert.equal(report?.conflictRanges.length, 0);

      const cert = store.issueReleaseCertificate("cert-corrected", rigId, passId);
      assert.deepEqual(cert.coverage?.confirmedStopIntervals, [
        { startSeq: 11, endSeq: 39 }, { startSeq: 43, endSeq: 99 },
      ]);
      assert.equal(store.verifyReleaseCertificate("cert-corrected").valid, true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("两张卡先后送达的跨卡争议与旧凭据效力", () => {
  it("第二张卡真实排料相交第一张已确认停采范围时留争议，旧凭据历史有效但不可再放行且重开重建", () => {
    const dir = tempStoreDir();
    try {
      const scenario = buildMillionStopCoverageScenario();
      const store = CartridgeJournalStore.openOrRecover(dir);
      store.ingestCartridge("cart-first-confirmed", scenario.cartridgeA);
      const cert = store.issueReleaseCertificate("cert-two-carts", scenario.rigId, scenario.passId);
      assert.equal(store.verifyReleaseCertificate(cert.certificateId).valid, true);
      assert.equal(store.assessCertificateForCurrentRelease(cert.certificateId).currentlyReleasable, true);

      store.ingestCartridge("cart-second-real-schedules", scenario.cartridgeB ?? Buffer.alloc(0));
      const assessment = store.assessCertificateForCurrentRelease(cert.certificateId);
      assert.equal(assessment.historicalValid, true);
      assert.equal(assessment.currentlyReleasable, false);
      assert.equal(assessment.currentStatus, "COVERAGE_DISPUTE");
      assert.equal(assessment.disputes.length, 2);
      assert.equal(assessment.coverageReport?.conflictRanges.length, 2);
      assert.deepEqual(
        assessment.coverageReport?.conflictRanges.map((r) => [r.startSeq, r.endSeq]).sort((a, b) => a[0] - b[0]),
        scenario.disputeSweeps.map((s) => [s.recordSeq, s.recordSeq]).sort((a, b) => a[0] - b[0]),
      );
      for (const dispute of assessment.disputes) {
        assert.equal(dispute.certificateId, cert.certificateId);
        assert.equal(dispute.sweepEvidence.cartridgeId, "cart-second-real-schedules");
        assert.equal(dispute.declarationEvidence.cartridgeId, "cart-first-confirmed");
        const inside = scenario.stopIntervals.some(
          (iv) => dispute.sweepSeq >= iv.startSeq && dispute.sweepSeq <= iv.endSeq,
        );
        assert.equal(inside, true);
      }
      assert.equal(cert.coverage?.confirmedStopIntervals.length, 16);
      assert.equal(store.verifyReleaseCertificate(cert.certificateId).valid, true);

      const reopened = CartridgeJournalStore.openOrRecover(dir);
      const reopenedAssessment = reopened.assessCertificateForCurrentRelease(cert.certificateId);
      assert.equal(reopenedAssessment.historicalValid, true);
      assert.equal(reopenedAssessment.currentlyReleasable, false);
      assert.equal(reopenedAssessment.disputes.length, 2);
      assert.throws(
        () => reopened.issueReleaseCertificate("cert-after-dispute", scenario.rigId, scenario.passId),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("没有新声明的旧卡仍按连续封签语义读取：完整旧趟次正常出证，缺号旧趟次 INCOMPLETE_GAP", () => {
    const dir = tempStoreDir();
    try {
      const store = CartridgeJournalStore.openOrRecover(dir);
      const complete = Buffer.concat([
        calibrationFrame(920, 1, 1),
        encodeTelemetryFrame({
          revision: 2, rigId: 920, passId: 1, recordSeq: 2,
          payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(4, 100_000, 1_000_000)] },
        }),
        sealFrame(920, 1, 3, {
          firstSweepSeq: 2, lastSweepSeq: 2, expectedSweepCount: 1,
          expectedCalibratedMassKg: 100_000, expectedPeakTorqueNm: 1_000_000,
          activeSectorMaskLo: 1 << 4,
        }),
      ]);
      store.ingestCartridge("legacy-complete", complete);
      const legacyCert = store.issueReleaseCertificate("cert-legacy", 920, 1);
      assert.equal(legacyCert.coverage, undefined);
      assert.equal(store.verifyReleaseCertificate("cert-legacy").valid, true);
      assert.equal(store.auditCurrentState().passes[0]?.status, "SEALED_RELEASED");

      const gappy = Buffer.concat([
        calibrationFrame(920, 2, 1),
        encodeTelemetryFrame({
          revision: 2, rigId: 920, passId: 2, recordSeq: 2,
          payload: { kind: RecordKind.SLEW_SECTOR_SWEEP, sweepDurationSec: 45, cells: [cell(4, 100_000, 1_000_000)] },
        }),
        sealFrame(920, 2, 6, {
          firstSweepSeq: 2, lastSweepSeq: 5, expectedSweepCount: 4,
          expectedCalibratedMassKg: 400_000, expectedPeakTorqueNm: 1_000_000,
          activeSectorMaskLo: 1 << 4,
        }),
      ]);
      store.ingestCartridge("legacy-gappy", gappy);
      const gappyVerdict = store.auditCurrentState().passes.find((p) => p.passId === 2);
      assert.equal(gappyVerdict?.status, "INCOMPLETE_GAP");
      assert.deepEqual(gappyVerdict?.missingSequences, [3, 4, 5]);
      assert.throws(
        () => store.issueReleaseCertificate("cert-legacy-gappy", 920, 2),
        (err: unknown) => err instanceof JournalIntegrityError && err.reasonCode === "PASS_NOT_RELEASABLE",
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

it("分析器对百万窗口只做区间代数，十六段输入即时闭合且不逐号循环", () => {
  const scenario = buildMillionStopCoverageScenario();
  const fakeState = {
    rigId: scenario.rigId, passId: scenario.passId,
    sealFrame: {
      recordSeq: scenario.sealSeq,
      payload: {
        kind: RecordKind.PASS_SEAL_DIGEST,
        firstSweepSeq: scenario.windowFirstSeq, lastSweepSeq: scenario.windowLastSeq,
        expectedSweepCount: scenario.sweeps.length,
        expectedCalibratedMassKg: scenario.expected.calibratedMassKg,
        expectedPeakTorqueNm: scenario.expected.peakTorqueNm,
        activeSectorMaskLo: scenario.expected.maskLo, activeSectorMaskMid: scenario.expected.maskMid,
        activeSectorMaskHi: scenario.expected.maskHi,
        adoptedDeclarationSeq: scenario.declarationSeq,
      },
    },
    sweeps: new Map(scenario.sweeps.map((s) => [s.recordSeq, { recordSeq: s.recordSeq, payload: { cells: s.cells } }])),
    declarations: [{
      recordSeq: scenario.declarationSeq,
      cartridgeId: "synthetic",
      payload: {
        kind: RecordKind.STOP_SAMPLING_DECLARATION as const,
        declarationVersion: 1, reasonCode: 7, intervals: scenario.stopIntervals,
      },
      frame: { startOffset: 0, endOffset: 1, rawSha256: "x", semanticDigest: "y" },
    }],
  } as unknown as Parameters<typeof analyzePassCoverage>[0];
  const report = analyzePassCoverage(fakeState);
  assert.equal(report.reconciled, true);
  assert.equal(report.confirmedStopRanges.length, 16);
  assert.equal(report.reservedSeqCount, 1_000_000);
});
