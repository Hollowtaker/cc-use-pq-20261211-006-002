import { CodecFaultError, crc32Ieee, encodeStrictUtf8Tag, decodeStrictUtf8Tag, COVERAGE_HANDOFF_LIMIT_BYTES } from "../types/contracts.js";
import type { StopSamplingInterval } from "../types/contracts.js";

/**
 * 停采范围编解码交接资料（SBR2 stop-handoff v1）。
 *
 * 这是与外层监测帧解耦的紧凑区间交接件：百万预留序号跨度下，十六段停采区间
 * 仅需百字节级编码，远低于 8 KiB 交付上限。格式为大端二进制 + 末尾 CRC32：
 *
 *   magic(4) = "STH1" | rigId(u16) | passId(u16) | adoptedDeclarationSeq(u32)
 *   | declarationVersion(u16) | reasonCode(u8) | flags(u8, bit0=supervisor)
 *   | [supervisorLen(u8) + utf8] | intervalCount(u16)
 *   | 每段: startSeq(ULEB128) + length(ULEB128, end-start+1)
 *   | crc32IEEE(u32, 覆盖 magic 之后到 CRC 之前的全部字节)
 */

export const STOP_HANDOFF_MAGIC = 0x53544831; // "STH1"
export const STOP_HANDOFF_SCHEMA = "sbr2-stop-handoff-v1" as const;
export const STOP_HANDOFF_MAX_BYTES = COVERAGE_HANDOFF_LIMIT_BYTES;

const FLAG_SUPERVISOR = 0x01;

export interface StopCoverageHandoff {
  readonly schema: typeof STOP_HANDOFF_SCHEMA;
  readonly rigId: number;
  readonly passId: number;
  /** 趟次封签实际采用的停采声明帧 recordSeq */
  readonly adoptedDeclarationSeq: number;
  readonly declarationVersion: number;
  readonly reasonCode: number;
  readonly supervisorId?: string;
  readonly intervals: readonly StopSamplingInterval[];
}

function writeUleb128(values: number[], value: number): void {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", `ULEB128 无法编码非负整数: ${String(value)}`);
  }
  let v = value;
  for (;;) {
    let byte = v & 0x7f;
    v = Math.floor(v / 128);
    if (v > 0) byte |= 0x80;
    values.push(byte);
    if (v === 0) return;
  }
}

function readUleb128(bytes: Uint8Array, cursor: { value: number }): number {
  let result = 0;
  let shift = 0;
  for (let i = 0; i < 8; i += 1) {
    if (cursor.value >= bytes.length) {
      throw new CodecFaultError("STOP_HANDOFF_INVALID", "交接资料 ULEB128 读取越界");
    }
    const byte = bytes[cursor.value++] ?? 0;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) return result >>> 0;
    shift += 7;
  }
  throw new CodecFaultError("STOP_HANDOFF_INVALID", "交接资料 ULEB128 编码过长");
}

function assertCanonicalIntervals(intervals: readonly StopSamplingInterval[]): void {
  if (intervals.length === 0 || intervals.length > 4096) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "停采交接区间数量非法");
  }
  let prevEnd = 0;
  for (const iv of intervals) {
    if (!Number.isInteger(iv.startSeq) || iv.startSeq < 1 || iv.startSeq > 0x7fffffff) {
      throw new CodecFaultError("STOP_HANDOFF_INVALID", `交接区间起点非法: ${String(iv.startSeq)}`);
    }
    if (!Number.isInteger(iv.endSeq) || iv.endSeq < iv.startSeq || iv.endSeq > 0x7fffffff) {
      throw new CodecFaultError("STOP_HANDOFF_INVALID", `交接区间终点非法: [${iv.startSeq}, ${String(iv.endSeq)}]`);
    }
    if (iv.startSeq <= prevEnd) {
      throw new CodecFaultError("STOP_HANDOFF_INVALID", "交接区间重叠或未按起点严格排序");
    }
    prevEnd = iv.endSeq;
  }
}

export function encodeStopCoverageHandoff(handoff: Omit<StopCoverageHandoff, "schema">): Buffer {
  if (!Number.isInteger(handoff.rigId) || handoff.rigId < 1 || handoff.rigId > 65535) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", `交接资料机组号非法: ${handoff.rigId}`);
  }
  if (!Number.isInteger(handoff.passId) || handoff.passId < 1 || handoff.passId > 65535) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", `交接资料趟次号非法: ${handoff.passId}`);
  }
  if (!Number.isInteger(handoff.adoptedDeclarationSeq) || handoff.adoptedDeclarationSeq < 1 || handoff.adoptedDeclarationSeq > 0x7fffffff) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "绑定声明序号非法");
  }
  if (!Number.isInteger(handoff.declarationVersion) || handoff.declarationVersion < 1 || handoff.declarationVersion > 65535) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "声明版本号非法");
  }
  if (!Number.isInteger(handoff.reasonCode) || handoff.reasonCode < 1 || handoff.reasonCode > 15) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "停采原因码非法");
  }
  assertCanonicalIntervals(handoff.intervals);

  const body: number[] = [];
  const pushU16 = (v: number): void => { body.push((v >>> 8) & 0xff, v & 0xff); };
  const pushU32 = (v: number): void => { body.push((v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff); };

  pushU32(STOP_HANDOFF_MAGIC);
  pushU16(handoff.rigId);
  pushU16(handoff.passId);
  pushU32(handoff.adoptedDeclarationSeq);
  pushU16(handoff.declarationVersion);
  body.push(handoff.reasonCode & 0xff);
  const supervisorBytes = handoff.supervisorId !== undefined ? encodeStrictUtf8Tag(handoff.supervisorId) : undefined;
  body.push(supervisorBytes !== undefined ? FLAG_SUPERVISOR : 0);
  if (supervisorBytes !== undefined) {
    body.push(supervisorBytes.length & 0xff);
    for (const b of supervisorBytes) body.push(b);
  }
  pushU16(handoff.intervals.length);
  for (const iv of handoff.intervals) {
    writeUleb128(body, iv.startSeq);
    writeUleb128(body, iv.endSeq - iv.startSeq + 1);
  }
  const bodyBuffer = Buffer.from(body);
  const crc = crc32Ieee(bodyBuffer, 4, bodyBuffer.length - 4) >>> 0;
  const output = Buffer.alloc(bodyBuffer.length + 4);
  bodyBuffer.copy(output, 0);
  output.writeUInt32BE(crc, bodyBuffer.length);
  if (output.length > STOP_HANDOFF_MAX_BYTES) {
    throw new CodecFaultError("COVERAGE_BUDGET_EXCEEDED", `停采交接资料 ${output.length} 字节超过 ${STOP_HANDOFF_MAX_BYTES} KiB 交付上限`);
  }
  return output;
}

export function decodeStopCoverageHandoff(bytes: Uint8Array): StopCoverageHandoff {
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  // magic(4) + rig(2) + pass(2) + adoptedSeq(4) + version(2) + reason(1) + flags(1) + count(2) + crc(4)
  if (buf.length < 22) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "交接资料长度不足");
  }
  if (buf.readUInt32BE(0) !== STOP_HANDOFF_MAGIC) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "交接资料魔数错误");
  }
  const bodyLength = buf.length - 4;
  const expectedCrc = buf.readUInt32BE(bodyLength);
  const actualCrc = crc32Ieee(buf, 4, bodyLength - 4) >>> 0;
  if (expectedCrc !== actualCrc) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", "交接资料 CRC32 校验失败");
  }
  let p = 4;
  const rigId = buf.readUInt16BE(p); p += 2;
  const passId = buf.readUInt16BE(p); p += 2;
  const adoptedDeclarationSeq = buf.readUInt32BE(p); p += 4;
  const declarationVersion = buf.readUInt16BE(p); p += 2;
  const reasonCode = buf[p++] ?? 0;
  const flags = buf[p++] ?? 0;
  let supervisorId: string | undefined;
  if ((flags & FLAG_SUPERVISOR) !== 0) {
    const len = buf[p++] ?? 0;
    if (len < 1 || p + len > bodyLength) throw new CodecFaultError("STOP_HANDOFF_INVALID", "班长标识长度越界");
    supervisorId = decodeStrictUtf8Tag(buf.subarray(p, p + len));
    p += len;
  }
  const intervalCount = buf.readUInt16BE(p); p += 2;
  const ulebCursor = { value: p };
  const intervals: StopSamplingInterval[] = [];
  let prevEnd = 0;
  for (let i = 0; i < intervalCount; i += 1) {
    const startSeq = readUleb128(buf, ulebCursor);
    const length = readUleb128(buf, ulebCursor);
    const endSeq = startSeq + length - 1;
    if (length < 1 || endSeq > 0x7fffffff || startSeq <= prevEnd) {
      throw new CodecFaultError("STOP_HANDOFF_INVALID", `交接区间非法或重叠: [${startSeq}, ${endSeq}]`);
    }
    prevEnd = endSeq;
    intervals.push({ startSeq, endSeq });
  }
  if (ulebCursor.value !== bodyLength) {
    throw new CodecFaultError("STOP_HANDOFF_INVALID", `交接资料存在 ${bodyLength - ulebCursor.value} 个未消费字节`);
  }
  return {
    schema: STOP_HANDOFF_SCHEMA, rigId, passId, adoptedDeclarationSeq,
    declarationVersion, reasonCode, ...(supervisorId !== undefined ? { supervisorId } : {}), intervals,
  };
}

/** 语义别名：与 encodeStopCoverageHandoff 相同的停采声明交接编码 */
export const encodeStopDeclarationHandoff = encodeStopCoverageHandoff;
export const decodeStopDeclarationHandoff = decodeStopCoverageHandoff;
