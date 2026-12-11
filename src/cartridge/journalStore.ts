import * as fs from "node:fs";
import * as path from "node:path";
import { BenchKinematicsLedger, FrameOccurrenceEvidence, IngestCartridgeSummary, StrideCoordinateSnapshot } from "../bench/kinematicsLedger.js";
import { CommissioningAuditReport, PassAuditor, PassVerdictStatus } from "../bench/passAuditor.js";
import { decodeSingleFrameAt } from "../capsule/envelope.js";
import { scanTelemetryBuffer, StreamScannerOptions } from "../capsule/streamScanner.js";
import {
  buildCoverageVerificationDetail, CoverageVerificationDetail, sealCoverageDetailArtifact,
  serializeCoverageDetail,
} from "../coverage/coverageDetail.js";
import {
  CoverageCertContextEntry, CoverageDispute, PassCoverageReport,
} from "../coverage/stopCoverage.js";
import { decodeStopCoverageHandoff, encodeStopCoverageHandoff } from "../coverage/stopHandoff.js";
import { CorruptSpan, RecordKind, sha256Hex, StopSamplingInterval } from "../types/contracts.js";

export class JournalIntegrityError extends Error {
  public readonly reasonCode: string;
  public constructor(reasonCode: string, message: string) {
    super(message);
    this.name = "JournalIntegrityError";
    this.reasonCode = reasonCode;
  }
}

export interface StoredCartridgeEntry {
  readonly ingestOrder: number;
  readonly cartridgeId: string;
  readonly blobRelativePath: string;
  readonly byteLength: number;
  readonly rawSha256: string;
  readonly decodedFrameCount: number;
  readonly corruptSpans: readonly CorruptSpan[];
}

export interface CertifiedFrameSliceRef {
  readonly recordSeq: number;
  readonly cartridgeId: string;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly rawSha256: string;
  readonly semanticDigest: string;
}

/**
 * 覆盖凭据出具依据：绑定封签实际采用的停采声明原始帧切片、确认区间快照，
 * 以及 <=8 KiB 交接资料/核查详情的哈希。凭据一旦签发，该依据即冻结，
 * 后续跨卡争议不会改写它——历史复验仍然有效，但当前再放行评估会被阻断。
 */
export interface CertificateCoverageBasis {
  readonly schema: "sbr2-coverage-basis-v1";
  readonly adoptedDeclarationSlice: CertifiedFrameSliceRef;
  readonly declarationVersion: number;
  readonly reasonCode: number;
  readonly supervisorId?: string;
  readonly confirmedStopIntervals: readonly StopSamplingInterval[];
  readonly handoffSha256: string;
  readonly handoffByteLength: number;
  readonly handoffBase64: string;
  readonly detailSha256: string;
  readonly detailByteLength: number;
}

export interface CommissioningReleaseCertificate {
  readonly certificateId: string;
  readonly rigId: number;
  readonly passId: number;
  readonly strideCoordinate: StrideCoordinateSnapshot;
  readonly calibratedMassKg: number;
  readonly peakTorqueNm: number;
  readonly sweepCount: number;
  readonly frameSlices: readonly CertifiedFrameSliceRef[];
  readonly certificateDigest: string;
  /** SBR2 停采覆盖凭据的出具依据；无停采声明的旧凭据缺省，保持连续封签语义 */
  readonly coverage?: CertificateCoverageBasis;
  /** 与覆盖依据哈希绑定的审核核查详情（区间分区 + 证据指针 + 承诺核对） */
  readonly coverageDetail?: CoverageVerificationDetail;
}

export interface CertificateCurrentReleaseAssessment {
  readonly certificateId: string;
  /** 原凭据自身摘要与全部原始卡带切片复验结果（历史出具依据仍然有效） */
  readonly historicalValid: boolean;
  readonly historicalFailureReason?: string;
  /** 以当前台账状态重新评估是否可用于当前再放行 */
  readonly currentlyReleasable: boolean;
  readonly currentStatus?: PassVerdictStatus;
  readonly reasons: readonly string[];
  readonly disputes: readonly CoverageDispute[];
  readonly coverageReport?: PassCoverageReport;
}

export interface CoverageArtifactExport {
  readonly certificateId: string;
  readonly handoffPath: string;
  readonly detailPath: string;
  readonly handoffByteLength: number;
  readonly detailByteLength: number;
}

interface PersistedJournalManifest {
  readonly schemaVersion: 1;
  readonly entries: readonly StoredCartridgeEntry[];
  readonly certificates: readonly CommissioningReleaseCertificate[];
  readonly manifestBodySha256: string;
}

export interface CartridgeIngestReceipt {
  readonly entry: StoredCartridgeEntry;
  readonly summary: IngestCartridgeSummary;
  readonly auditReport: CommissioningAuditReport;
}

export interface CertificateVerificationResult {
  readonly valid: boolean;
  readonly certificateId: string;
  readonly verifiedFrameCount: number;
  readonly failureReason?: string;
}

function sanitizeIdForFilename(id: string): string {
  const cleaned = id.replace(/[^A-Za-z0-9_.-]+/g, "_").slice(0, 48);
  return cleaned.length > 0 ? cleaned : "cartridge";
}

const computeManifestBodyDigest = (entries: readonly StoredCartridgeEntry[], certificates: readonly CommissioningReleaseCertificate[]): string =>
  sha256Hex(JSON.stringify({ schemaVersion: 1, entries, certificates }));

function writeFileAtomic(targetPath: string, data: Uint8Array | string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `${path.basename(targetPath)}.tmp.${process.pid}.${Date.now()}`);
  fs.writeFileSync(tmpPath, data);
  fs.renameSync(tmpPath, targetPath);
}

export class CartridgeJournalStore {
  private readonly storeDir: string;
  private readonly blobsDir: string;
  private readonly manifestPath: string;
  private readonly scannerOptions: StreamScannerOptions;
  private readonly ledger = new BenchKinematicsLedger();
  private readonly auditor = new PassAuditor();
  private readonly entries: StoredCartridgeEntry[] = [];
  private readonly certificates: CommissioningReleaseCertificate[] = [];
  private readonly cleanedTempFiles: string[] = [];

  private constructor(storeDir: string, scannerOptions: StreamScannerOptions = {}) {
    this.storeDir = path.resolve(storeDir);
    this.blobsDir = path.join(this.storeDir, "blobs");
    this.manifestPath = path.join(this.storeDir, "manifest.json");
    this.scannerOptions = { recover: true, ...scannerOptions };
  }

  public static openOrRecover(storeDir: string, scannerOptions: StreamScannerOptions = {}): CartridgeJournalStore {
    const store = new CartridgeJournalStore(storeDir, scannerOptions);
    store.initializeAndReplay();
    return store;
  }

  public getCleanedTempFiles(): readonly string[] { return this.cleanedTempFiles; }
  public getEntries(): readonly StoredCartridgeEntry[] { return [...this.entries]; }
  public getCertificates(): readonly CommissioningReleaseCertificate[] { return [...this.certificates]; }
  public getLedger(): BenchKinematicsLedger { return this.ledger; }
  public auditCurrentState(): CommissioningAuditReport {
    const coverageCertificates: CoverageCertContextEntry[] = this.certificates
      .filter((cert) => cert.coverage !== undefined)
      .map((cert) => ({
        certificateId: cert.certificateId,
        rigId: cert.rigId,
        passId: cert.passId,
        adoptedDeclarationSeq: cert.coverage?.adoptedDeclarationSlice.recordSeq ?? 0,
      }));
    return this.auditor.auditLedger(this.ledger, { coverageCertificates });
  }

  /** 取某趟次当前的 SBR2 覆盖分区报告（未封签或无声明时返回 LEGACY 模式报告） */
  public getCoverageReport(rigId: number, passId: number): PassCoverageReport | undefined {
    return this.auditCurrentState().passes.find((p) => p.rigId === rigId && p.passId === passId)?.coverage;
  }

  /**
   * 汇总当前台账中已留痕的覆盖争议（跨卡真实排料落入已确认停采范围）。
   * 争议由卡带重放确定性重建；可按凭据号过滤（只返回该凭据出具后被后续卡带触发的争议）。
   */
  public getCoverageDisputes(certificateId?: string): CoverageDispute[] {
    const disputes: CoverageDispute[] = [];
    for (const verdict of this.auditCurrentState().passes) {
      for (const dispute of verdict.coverage?.disputes ?? []) {
        if (certificateId === undefined || dispute.certificateId === certificateId) disputes.push(dispute);
      }
    }
    return disputes;
  }

  public ingestCartridge(cartridgeId: string, rawBytes: Uint8Array): CartridgeIngestReceipt {
    if (cartridgeId.trim().length === 0) throw new JournalIntegrityError("EMPTY_CARTRIDGE_ID", "卡带标识不得为空");
    const order = this.entries.length + 1;
    const fileName = `${String(order).padStart(4, "0")}-${sanitizeIdForFilename(cartridgeId)}.bin`;
    const relativeBlob = path.posix.join("blobs", fileName);
    const rawCopy = Buffer.from(rawBytes);
    writeFileAtomic(path.join(this.storeDir, "blobs", fileName), rawCopy);

    const scanResult = scanTelemetryBuffer(rawCopy, this.scannerOptions);
    const entry: StoredCartridgeEntry = {
      ingestOrder: order, cartridgeId, blobRelativePath: relativeBlob, byteLength: rawCopy.length,
      rawSha256: sha256Hex(rawCopy), decodedFrameCount: scanResult.frames.length, corruptSpans: scanResult.corruptSpans,
    };
    this.persistManifest([...this.entries, entry], this.certificates);
    this.entries.push(entry);
    const summary = this.ledger.ingestScanResult(cartridgeId, scanResult);
    return { entry, summary, auditReport: this.auditCurrentState() };
  }

  public issueReleaseCertificate(certificateId: string, rigId: number, passId: number): CommissioningReleaseCertificate {
    if (this.certificates.some((c) => c.certificateId === certificateId)) {
      throw new JournalIntegrityError("DUPLICATE_CERTIFICATE_ID", `放行凭据编号重复: ${certificateId}`);
    }
    const auditReport = this.auditCurrentState();
    const verdict = auditReport.passes.find((p) => p.rigId === rigId && p.passId === passId);
    if (verdict === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", `未找到机组 ${rigId} 趟次 ${passId}`);
    if (verdict.status !== "SEALED_RELEASED") throw new JournalIntegrityError("PASS_NOT_RELEASABLE", `趟次状态为 ${verdict.status}，禁止放行：${verdict.statusReasons.join("；")}`);
    const passState = this.ledger.getPassState(rigId, passId);
    if (passState === undefined) throw new JournalIntegrityError("PASS_NOT_FOUND", "台账缺少对应趟次状态");

    const frameSlices: CertifiedFrameSliceRef[] = [];
    for (const seq of [...passState.acceptedSeqs.keys()].sort((a, b) => a - b)) {
      const primary: FrameOccurrenceEvidence | undefined = this.ledger.getRecordOccurrences(rigId, passId, seq).find((o) => o.disposition === "PRIMARY_ACCEPTED");
      if (primary === undefined) throw new JournalIntegrityError("MISSING_PRIMARY_EVIDENCE", `序号 ${seq} 缺少主证据记录`);
      frameSlices.push({
        recordSeq: seq, cartridgeId: primary.cartridgeId, startOffset: primary.startOffset,
        endOffset: primary.endOffset, rawSha256: primary.rawSha256, semanticDigest: primary.semanticDigest,
      });
    }

    let coverage: CertificateCoverageBasis | undefined;
    let coverageDetail: CoverageVerificationDetail | undefined;
    const report = verdict.coverage;
    if (report !== undefined && report.hasDeclarationScope) {
      if (!report.reconciled || report.adoptedDeclaration === undefined || verdict.sealCommitment?.allMatched !== true) {
        throw new JournalIntegrityError(
          "COVERAGE_NOT_RECONCILED",
          `停采覆盖未闭合，禁止仅凭已到排料合计签发凭据: ${report.issues.map((i) => i.message).join("；") || "封签承诺核对未通过"}`,
        );
      }
      const adopted = report.adoptedDeclaration;
      const declarationSlice = frameSlices.find((slice) => slice.recordSeq === adopted.recordSeq);
      if (declarationSlice === undefined) {
        throw new JournalIntegrityError("MISSING_PRIMARY_EVIDENCE", `封签实际采用的停采声明 #${adopted.recordSeq} 缺少卡带主证据切片`);
      }
      const handoff = encodeStopCoverageHandoff({
        rigId, passId,
        adoptedDeclarationSeq: adopted.recordSeq,
        declarationVersion: adopted.declarationVersion,
        reasonCode: adopted.reasonCode,
        ...(adopted.supervisorId !== undefined ? { supervisorId: adopted.supervisorId } : {}),
        intervals: adopted.intervals,
      });
      coverageDetail = buildCoverageVerificationDetail(report, {
        sealCommitment: verdict.sealCommitment,
        handoff: { sha256: sha256Hex(handoff), byteLength: handoff.length },
      });
      const detailBytes = serializeCoverageDetail(coverageDetail);
      const detailArtifact = sealCoverageDetailArtifact(coverageDetail);
      if (!detailArtifact.withinLimit) {
        throw new JournalIntegrityError("COVERAGE_BUDGET_EXCEEDED", `核查详情 ${detailArtifact.byteLength} 字节超过 8 KiB 交付上限`);
      }
      coverage = {
        schema: "sbr2-coverage-basis-v1",
        adoptedDeclarationSlice: declarationSlice,
        declarationVersion: adopted.declarationVersion,
        reasonCode: adopted.reasonCode,
        ...(adopted.supervisorId !== undefined ? { supervisorId: adopted.supervisorId } : {}),
        confirmedStopIntervals: report.confirmedStopRanges.map((range) => ({ startSeq: range.startSeq, endSeq: range.endSeq })),
        handoffSha256: sha256Hex(handoff),
        handoffByteLength: handoff.length,
        handoffBase64: handoff.toString("base64"),
        detailSha256: sha256Hex(detailBytes),
        detailByteLength: detailBytes.length,
      };
    }

    const bodyForDigest: Record<string, unknown> = {
      certificateId, rigId, passId, strideCoordinate: this.ledger.getStrideSnapshot(rigId, verdict.strideIndex),
      calibratedMassKg: verdict.calibratedMassKg, peakTorqueNm: verdict.peakTorqueNm, sweepCount: verdict.observedSweepCount, frameSlices,
    };
    if (coverage !== undefined) bodyForDigest["coverage"] = coverage;
    if (coverageDetail !== undefined) bodyForDigest["coverageDetail"] = coverageDetail;
    const certificate: CommissioningReleaseCertificate = {
      certificateId, rigId, passId,
      strideCoordinate: bodyForDigest.strideCoordinate as StrideCoordinateSnapshot,
      calibratedMassKg: verdict.calibratedMassKg, peakTorqueNm: verdict.peakTorqueNm,
      sweepCount: verdict.observedSweepCount, frameSlices,
      ...(coverage !== undefined ? { coverage } : {}),
      ...(coverageDetail !== undefined ? { coverageDetail } : {}),
      certificateDigest: sha256Hex(JSON.stringify(bodyForDigest)),
    };
    this.persistManifest(this.entries, [...this.certificates, certificate]);
    this.certificates.push(certificate);
    return certificate;
  }

  /**
   * 导出审核方可独立读取的两件交付资料：紧凑停采交接二进制与核查详情 JSON。
   * 资料取自凭据冻结的覆盖依据，不随后续台账状态变化。
   */
  public writeCoverageArtifacts(certificateId: string): CoverageArtifactExport {
    const cert = this.certificates.find((c) => c.certificateId === certificateId);
    if (cert === undefined || cert.coverage === undefined || cert.coverageDetail === undefined) {
      throw new JournalIntegrityError("COVERAGE_CERTIFICATE_NOT_FOUND", `凭据 ${certificateId} 不包含 SBR2 覆盖依据`);
    }
    const dir = path.join(this.storeDir, "coverage-artifacts", sanitizeIdForFilename(certificateId));
    const handoffPath = path.join(dir, "stop-handoff.bin");
    const detailPath = path.join(dir, "coverage-detail.json");
    writeFileAtomic(handoffPath, Buffer.from(cert.coverage.handoffBase64, "base64"));
    writeFileAtomic(detailPath, serializeCoverageDetail(cert.coverageDetail));
    return {
      certificateId, handoffPath, detailPath,
      handoffByteLength: cert.coverage.handoffByteLength, detailByteLength: cert.coverage.detailByteLength,
    };
  }

  /**
   * 以当前台账状态评估旧凭据能否用于“当前再放行”。
   * 历史字节复验始终独立返回；跨卡争议只阻断当前放行，不抹销原出具依据。
   */
  public assessCertificateForCurrentRelease(certificateId: string): CertificateCurrentReleaseAssessment {
    const cert = this.certificates.find((c) => c.certificateId === certificateId);
    const historical = this.verifyReleaseCertificate(certificateId);
    if (cert === undefined) {
      return {
        certificateId, historicalValid: false, historicalFailureReason: historical.failureReason ?? "未找到指定放行凭据",
        currentlyReleasable: false, reasons: ["凭据不存在"], disputes: [],
      };
    }
    const report = this.auditCurrentState();
    const verdict = report.passes.find((p) => p.rigId === cert.rigId && p.passId === cert.passId);
    const disputes = (verdict?.coverage?.disputes ?? []).filter((d) => d.certificateId === certificateId);
    const currentlyReleasable = historical.valid && verdict?.status === "SEALED_RELEASED";
    return {
      certificateId,
      historicalValid: historical.valid,
      ...(historical.failureReason !== undefined ? { historicalFailureReason: historical.failureReason } : {}),
      currentlyReleasable,
      ...(verdict?.status !== undefined ? { currentStatus: verdict.status } : {}),
      reasons: verdict?.statusReasons ?? [],
      disputes,
      ...(verdict?.coverage !== undefined ? { coverageReport: verdict.coverage } : {}),
    };
  }

  public verifyReleaseCertificate(certificateId: string): CertificateVerificationResult {
    const cert = this.certificates.find((c) => c.certificateId === certificateId);
    if (cert === undefined) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "未找到指定放行凭据" };
    const expectedDigest = sha256Hex(JSON.stringify({
      certificateId: cert.certificateId, rigId: cert.rigId, passId: cert.passId, strideCoordinate: cert.strideCoordinate,
      calibratedMassKg: cert.calibratedMassKg, peakTorqueNm: cert.peakTorqueNm, sweepCount: cert.sweepCount, frameSlices: cert.frameSlices,
      ...(cert.coverage !== undefined ? { coverage: cert.coverage } : {}),
      ...(cert.coverageDetail !== undefined ? { coverageDetail: cert.coverageDetail } : {}),
    }));
    if (expectedDigest !== cert.certificateDigest) return { valid: false, certificateId, verifiedFrameCount: 0, failureReason: "放行凭据签名摘要不匹配" };

    let verifiedCount = 0;
    const decodedBySeq = new Map<number, ReturnType<typeof decodeSingleFrameAt>>();
    for (const sliceRef of cert.frameSlices) {
      const entry = this.entries.find((e) => e.cartridgeId === sliceRef.cartridgeId);
      if (entry === undefined) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `缺少卡带卷: ${sliceRef.cartridgeId}` };
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "卡带原件缺失" };
      const blob = fs.readFileSync(blobPath);
      if (sliceRef.startOffset < 0 || sliceRef.endOffset > blob.length || sliceRef.startOffset >= sliceRef.endOffset) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "帧偏移越界" };
      }
      const rawSlice = blob.subarray(sliceRef.startOffset, sliceRef.endOffset);
      if (sha256Hex(rawSlice) !== sliceRef.rawSha256) return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "原始字节哈希不匹配" };
      try {
        const decoded = decodeSingleFrameAt(rawSlice, 0, sliceRef.startOffset);
        if (decoded.semanticDigest !== sliceRef.semanticDigest) {
          return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: "重解码逻辑摘要不一致" };
        }
        decodedBySeq.set(sliceRef.recordSeq, decoded);
      } catch (err) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: `重解码失败: ${String(err)}` };
      }
      verifiedCount += 1;
    }

    if (cert.coverage !== undefined) {
      const basisFailure = this.verifyCoverageBasis(cert, decodedBySeq);
      if (basisFailure !== undefined) {
        return { valid: false, certificateId, verifiedFrameCount: verifiedCount, failureReason: basisFailure };
      }
    }
    return { valid: true, certificateId, verifiedFrameCount: verifiedCount };
  }

  /** 复验覆盖依据自身的交接件/详情哈希与声明原始帧区间一致性 */
  private verifyCoverageBasis(
    cert: CommissioningReleaseCertificate,
    decodedBySeq: ReadonlyMap<number, ReturnType<typeof decodeSingleFrameAt>>,
  ): string | undefined {
    const basis = cert.coverage;
    if (basis === undefined) return undefined;
    let handoffBytes: Buffer;
    try {
      handoffBytes = Buffer.from(basis.handoffBase64, "base64");
      const handoff = decodeStopCoverageHandoff(handoffBytes);
      if (sha256Hex(handoffBytes) !== basis.handoffSha256) return "停采交接资料哈希与凭据依据不符";
      if (handoffBytes.length !== basis.handoffByteLength) {
        return "停采交接资料长度与凭据依据不符";
      }
      if (handoff.adoptedDeclarationSeq !== basis.adoptedDeclarationSlice.recordSeq) {
        return "交接资料绑定的声明序号与凭据依据不符";
      }
      if (JSON.stringify(handoff.intervals) !== JSON.stringify(basis.confirmedStopIntervals)) {
        return "交接资料停采区间与凭据确认区间不一致";
      }
    } catch (err) {
      return `停采交接资料复验失败: ${String(err)}`;
    }
    if (cert.coverageDetail !== undefined) {
      const detailBytes = serializeCoverageDetail(cert.coverageDetail);
      if (sha256Hex(detailBytes) !== basis.detailSha256) return "核查详情哈希与凭据依据不符";
      if (detailBytes.length !== basis.detailByteLength) return "核查详情长度与凭据依据不符";
    }
    const declarationFrame = decodedBySeq.get(basis.adoptedDeclarationSlice.recordSeq);
    if (declarationFrame === undefined) return "缺少采用停采声明的已验证帧切片";
    if (declarationFrame.payload.kind !== RecordKind.STOP_SAMPLING_DECLARATION) {
      return "凭据绑定的声明帧类型不是停采声明";
    }
    const declaredIntervals = declarationFrame.payload.intervals;
    if (JSON.stringify(declaredIntervals) !== JSON.stringify(basis.confirmedStopIntervals)) {
      return "原始卡带声明区间与凭据冻结的确认空档不一致";
    }
    return undefined;
  }

  private initializeAndReplay(): void {
    fs.mkdirSync(this.blobsDir, { recursive: true });
    this.cleanupLeftoverTempFiles(this.storeDir);
    this.cleanupLeftoverTempFiles(this.blobsDir);
    if (!fs.existsSync(this.manifestPath)) return;

    let parsed: PersistedJournalManifest;
    try {
      parsed = JSON.parse(fs.readFileSync(this.manifestPath, "utf8")) as PersistedJournalManifest;
    } catch (err) {
      throw new JournalIntegrityError("MANIFEST_CORRUPT_JSON", `卡带清单无法解析: ${String(err)}`);
    }
    if (parsed.schemaVersion !== 1 || !Array.isArray(parsed.entries) || !Array.isArray(parsed.certificates)) {
      throw new JournalIntegrityError("MANIFEST_SCHEMA_INVALID", "卡带清单结构版本非法");
    }
    if (parsed.manifestBodySha256 !== computeManifestBodyDigest(parsed.entries, parsed.certificates)) {
      throw new JournalIntegrityError("MANIFEST_DIGEST_MISMATCH", "卡带清单摘要校验失败");
    }
    for (const entry of parsed.entries) {
      const blobPath = path.join(this.storeDir, entry.blobRelativePath);
      if (!fs.existsSync(blobPath)) throw new JournalIntegrityError("BLOB_MISSING", `卡带原件缺失: ${entry.blobRelativePath}`);
      const rawBytes = fs.readFileSync(blobPath);
      if (rawBytes.length !== entry.byteLength || sha256Hex(rawBytes) !== entry.rawSha256) {
        throw new JournalIntegrityError("BLOB_HASH_MISMATCH", `卡带原件哈希与清单不符: ${entry.cartridgeId}`);
      }
      this.entries.push(entry);
      this.ledger.ingestScanResult(entry.cartridgeId, scanTelemetryBuffer(rawBytes, this.scannerOptions));
    }
    for (const cert of parsed.certificates) this.certificates.push(cert);
  }

  private cleanupLeftoverTempFiles(dirPath: string): void {
    if (!fs.existsSync(dirPath)) return;
    for (const item of fs.readdirSync(dirPath)) {
      if (item.includes(".tmp.")) {
        const full = path.join(dirPath, item);
        fs.rmSync(full, { force: true });
        this.cleanedTempFiles.push(full);
      }
    }
  }

  private persistManifest(entries: readonly StoredCartridgeEntry[], certificates: readonly CommissioningReleaseCertificate[]): void {
    writeFileAtomic(this.manifestPath, JSON.stringify({
      schemaVersion: 1, entries, certificates, manifestBodySha256: computeManifestBodyDigest(entries, certificates),
    }, null, 2));
  }
}
