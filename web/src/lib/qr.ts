// Pure TypeScript ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1–20).
// Renders locally to compact SVG path data — zero external requests, zero secret leakage.

interface VersionSpec {
  ecPerBlock: number
  g1Blocks: number
  g1Data: number
  g2Blocks: number
  g2Data: number
  align: number[]
}

const VERSIONS: VersionSpec[] = [
  // 1..20 (index 0 = version 1)
  { ecPerBlock: 7, g1Blocks: 1, g1Data: 19, g2Blocks: 0, g2Data: 0, align: [] },
  { ecPerBlock: 10, g1Blocks: 1, g1Data: 34, g2Blocks: 0, g2Data: 0, align: [6, 18] },
  { ecPerBlock: 15, g1Blocks: 1, g1Data: 55, g2Blocks: 0, g2Data: 0, align: [6, 22] },
  { ecPerBlock: 20, g1Blocks: 1, g1Data: 80, g2Blocks: 0, g2Data: 0, align: [6, 26] },
  { ecPerBlock: 26, g1Blocks: 1, g1Data: 108, g2Blocks: 0, g2Data: 0, align: [6, 30] },
  { ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 0, g2Data: 0, align: [6, 34] },
  { ecPerBlock: 20, g1Blocks: 2, g1Data: 78, g2Blocks: 0, g2Data: 0, align: [6, 22, 38] },
  { ecPerBlock: 24, g1Blocks: 2, g1Data: 97, g2Blocks: 0, g2Data: 0, align: [6, 24, 42] },
  { ecPerBlock: 30, g1Blocks: 2, g1Data: 116, g2Blocks: 0, g2Data: 0, align: [6, 26, 46] },
  { ecPerBlock: 18, g1Blocks: 2, g1Data: 68, g2Blocks: 2, g2Data: 69, align: [6, 28, 50] },
  { ecPerBlock: 20, g1Blocks: 4, g1Data: 81, g2Blocks: 0, g2Data: 0, align: [6, 30, 54] },
  { ecPerBlock: 24, g1Blocks: 2, g1Data: 92, g2Blocks: 2, g2Data: 93, align: [6, 32, 58] },
  { ecPerBlock: 26, g1Blocks: 4, g1Data: 107, g2Blocks: 0, g2Data: 0, align: [6, 34, 62] },
  { ecPerBlock: 30, g1Blocks: 3, g1Data: 115, g2Blocks: 1, g2Data: 116, align: [6, 26, 46, 66] },
  { ecPerBlock: 22, g1Blocks: 5, g1Data: 87, g2Blocks: 1, g2Data: 88, align: [6, 26, 48, 70] },
  { ecPerBlock: 24, g1Blocks: 5, g1Data: 98, g2Blocks: 1, g2Data: 99, align: [6, 26, 50, 74] },
  { ecPerBlock: 28, g1Blocks: 1, g1Data: 107, g2Blocks: 5, g2Data: 108, align: [6, 30, 54, 78] },
  { ecPerBlock: 30, g1Blocks: 5, g1Data: 120, g2Blocks: 1, g2Data: 121, align: [6, 30, 56, 82] },
  { ecPerBlock: 28, g1Blocks: 3, g1Data: 113, g2Blocks: 4, g2Data: 114, align: [6, 30, 58, 86] },
  { ecPerBlock: 28, g1Blocks: 3, g1Data: 107, g2Blocks: 5, g2Data: 108, align: [6, 34, 62, 90] },
]

// GF(256) arithmetic with primitive polynomial 0x11D
const GF_EXP = new Uint8Array(512)
const GF_LOG = new Uint8Array(256)
{
  let x = 1
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x
    GF_LOG[x] = i
    x <<= 1
    if (x & 0x100) x ^= 0x11d
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255]
}

function gfMul(a: number, b: number): number {
  return a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]
}

function rsGenerator(degree: number): Uint8Array {
  let poly = new Uint8Array([1])
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(poly.length + 1)
    const factor = GF_EXP[i]
    for (let j = 0; j < poly.length; j++) {
      next[j] ^= poly[j]
      next[j + 1] ^= gfMul(poly[j], factor)
    }
    poly = next
  }
  return poly
}

function rsRemainder(data: Uint8Array, ecCount: number): Uint8Array {
  const gen = rsGenerator(ecCount)
  const rem = new Uint8Array(ecCount)
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0]
    rem.copyWithin(0, 1)
    rem[ecCount - 1] = 0
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j++) {
        rem[j] ^= gfMul(gen[j + 1], factor)
      }
    }
  }
  return rem
}

function formatBits(mask: number): number {
  // ECC Level L = 0b01
  const data = (0b01 << 3) | (mask & 7)
  let rem = data << 10
  for (let i = 4; i >= 0; i--) {
    if (rem & (1 << (i + 10))) rem ^= 0x537 << i
  }
  return ((data << 10) | rem) ^ 0x5412
}

function versionBits(version: number): number {
  let rem = version << 12
  for (let i = 5; i >= 0; i--) {
    if (rem & (1 << (i + 12))) rem ^= 0x1f25 << i
  }
  return (version << 12) | rem
}

function maskCond(mask: number, r: number, c: number): boolean {
  switch (mask) {
    case 0:
      return (r + c) % 2 === 0
    case 1:
      return r % 2 === 0
    case 2:
      return c % 3 === 0
    case 3:
      return (r + c) % 3 === 0
    case 4:
      return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0
    case 5:
      return ((r * c) % 2) + ((r * c) % 3) === 0
    case 6:
      return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0
    default:
      return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0
  }
}

function buildMatrix(version: number, codewords: Uint8Array, mask: number): Uint8Array {
  const size = version * 4 + 17
  const mod = new Uint8Array(size * size)
  const fn = new Uint8Array(size * size)
  const setFn = (r: number, c: number, dark: boolean) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return
    fn[r * size + c] = 1
    mod[r * size + c] = dark ? 1 : 0
  }

  // Finder patterns + separators
  const placeFinder = (tr: number, tc: number) => {
    for (let dr = -1; dr <= 7; dr++) {
      for (let dc = -1; dc <= 7; dc++) {
        const dark =
          dr >= 0 &&
          dr <= 6 &&
          dc >= 0 &&
          dc <= 6 &&
          (dr === 0 || dr === 6 || dc === 0 || dc === 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4))
        setFn(tr + dr, tc + dc, dark)
      }
    }
  }
  placeFinder(0, 0)
  placeFinder(0, size - 7)
  placeFinder(size - 7, 0)

  // Timing patterns
  for (let i = 8; i < size - 8; i++) {
    setFn(6, i, i % 2 === 0)
    setFn(i, 6, i % 2 === 0)
  }

  // Alignment patterns
  const centers = VERSIONS[version - 1].align
  for (const r of centers) {
    for (const c of centers) {
      if (fn[r * size + c]) continue
      for (let dr = -2; dr <= 2; dr++) {
        for (let dc = -2; dc <= 2; dc++) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1
          setFn(r + dr, c + dc, dark)
        }
      }
    }
  }

  // Reserve format info areas & dark module
  for (let i = 0; i < 9; i++) {
    if (!fn[8 * size + i]) setFn(8, i, false)
    if (!fn[i * size + 8]) setFn(i, 8, false)
  }
  for (let i = 0; i < 8; i++) {
    setFn(8, size - 1 - i, false)
  }
  for (let i = 0; i < 7; i++) {
    setFn(size - 1 - i, 8, false)
  }
  setFn(size - 8, 8, true)

  // Version info for v >= 7
  if (version >= 7) {
    const bits = versionBits(version)
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1
      const a = Math.floor(i / 3)
      const b = size - 11 + (i % 3)
      setFn(a, b, dark)
      setFn(b, a, dark)
    }
  }

  // Place data bits in zigzag columns right-to-left
  let bitIdx = 0
  const totalBits = codewords.length * 8
  let upward = true
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5
    for (let step = 0; step < size; step++) {
      const r = upward ? size - 1 - step : step
      for (let dx = 0; dx < 2; dx++) {
        const c = right - dx
        const idx = r * size + c
        if (fn[idx]) continue
        let dark = false
        if (bitIdx < totalBits) {
          dark = ((codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1) === 1
          bitIdx++
        }
        if (maskCond(mask, r, c)) dark = !dark
        mod[idx] = dark ? 1 : 0
      }
    }
    upward = !upward
  }

  // Write format bits (bit 14 = MSB, bit 0 = LSB per ISO/IEC 18004)
  const fmt = formatBits(mask)
  const fbit = (k: number) => ((fmt >>> k) & 1) === 1
  // Copy 1: around top-left finder
  for (let i = 0; i <= 5; i++) setFn(8, i, fbit(14 - i))
  setFn(8, 7, fbit(8))
  setFn(8, 8, fbit(7))
  setFn(7, 8, fbit(6))
  for (let i = 0; i <= 5; i++) setFn(5 - i, 8, fbit(5 - i))
  // Copy 2: bottom-left vertical (bits 14..8) & top-right horizontal (bits 7..0)
  for (let i = 0; i < 7; i++) setFn(size - 1 - i, 8, fbit(14 - i))
  for (let i = 0; i < 8; i++) setFn(8, size - 8 + i, fbit(7 - i))

  return mod
}

function penalty(mod: Uint8Array, size: number): number {
  let score = 0
  // N1: adjacent same-color runs >= 5
  for (let r = 0; r < size; r++) {
    let run = 1
    let prev = mod[r * size]
    for (let c = 1; c < size; c++) {
      const cur = mod[r * size + c]
      if (cur === prev) {
        run++
      } else {
        if (run >= 5) score += 3 + (run - 5)
        prev = cur
        run = 1
      }
    }
    if (run >= 5) score += 3 + (run - 5)
  }
  for (let c = 0; c < size; c++) {
    let run = 1
    let prev = mod[c]
    for (let r = 1; r < size; r++) {
      const cur = mod[r * size + c]
      if (cur === prev) {
        run++
      } else {
        if (run >= 5) score += 3 + (run - 5)
        prev = cur
        run = 1
      }
    }
    if (run >= 5) score += 3 + (run - 5)
  }
  // N2: 2x2 blocks
  for (let r = 0; r < size - 1; r++) {
    for (let c = 0; c < size - 1; c++) {
      const v = mod[r * size + c]
      if (v === mod[r * size + c + 1] && v === mod[(r + 1) * size + c] && v === mod[(r + 1) * size + c + 1]) {
        score += 3
      }
    }
  }
  // N4: dark balance
  let dark = 0
  for (let i = 0; i < mod.length; i++) dark += mod[i]
  const pct = (dark * 100) / mod.length
  score += Math.floor(Math.abs(pct - 50) / 5) * 10
  return score
}

export interface QrMatrix {
  size: number
  quiet: number
  path: string
}

export function encodeQr(text: string): QrMatrix | null {
  if (!text) return null
  const bytes = new TextEncoder().encode(text)
  let version = 0
  for (let v = 1; v <= VERSIONS.length; v++) {
    const spec = VERSIONS[v - 1]
    const totalData = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data
    const headerBits = 4 + (v <= 9 ? 8 : 16)
    const maxBytes = Math.floor((totalData * 8 - headerBits) / 8)
    if (bytes.length <= maxBytes) {
      version = v
      break
    }
  }
  if (!version) return null

  const spec = VERSIONS[version - 1]
  const totalData = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data
  const buf: number[] = []
  let curByte = 0
  let curBits = 0
  const pushBits = (val: number, len: number) => {
    for (let i = len - 1; i >= 0; i--) {
      curByte = (curByte << 1) | ((val >>> i) & 1)
      curBits++
      if (curBits === 8) {
        buf.push(curByte)
        curByte = 0
        curBits = 0
      }
    }
  }

  // Byte mode (0100) + length + payload
  pushBits(0b0100, 4)
  pushBits(bytes.length, version <= 9 ? 8 : 16)
  for (const b of bytes) pushBits(b, 8)
  // Terminator + zero-pad to byte
  const remBits = totalData * 8 - (buf.length * 8 + curBits)
  if (remBits > 0) pushBits(0, Math.min(4, remBits))
  if (curBits > 0) pushBits(0, 8 - curBits)
  let padIdx = 0
  while (buf.length < totalData) {
    buf.push(padIdx % 2 === 0 ? 0xec : 0x11)
    padIdx++
  }

  // Split into RS blocks & interleave
  const dataBlocks: Uint8Array[] = []
  const ecBlocks: Uint8Array[] = []
  let offset = 0
  for (let i = 0; i < spec.g1Blocks; i++) {
    const slice = new Uint8Array(buf.slice(offset, offset + spec.g1Data))
    offset += spec.g1Data
    dataBlocks.push(slice)
    ecBlocks.push(rsRemainder(slice, spec.ecPerBlock))
  }
  for (let i = 0; i < spec.g2Blocks; i++) {
    const slice = new Uint8Array(buf.slice(offset, offset + spec.g2Data))
    offset += spec.g2Data
    dataBlocks.push(slice)
    ecBlocks.push(rsRemainder(slice, spec.ecPerBlock))
  }

  const maxDataLen = Math.max(spec.g1Data, spec.g2Data)
  const out: number[] = []
  for (let i = 0; i < maxDataLen; i++) {
    for (const blk of dataBlocks) if (i < blk.length) out.push(blk[i])
  }
  for (let i = 0; i < spec.ecPerBlock; i++) {
    for (const blk of ecBlocks) out.push(blk[i])
  }
  const codewords = new Uint8Array(out)

  const size = version * 4 + 17
  let best = buildMatrix(version, codewords, 0)
  let bestScore = penalty(best, size)
  for (let m = 1; m < 8; m++) {
    const cand = buildMatrix(version, codewords, m)
    const sc = penalty(cand, size)
    if (sc < bestScore) {
      best = cand
      bestScore = sc
    }
  }

  const quiet = 4
  const parts: string[] = []
  for (let r = 0; r < size; r++) {
    let c = 0
    while (c < size) {
      if (!best[r * size + c]) {
        c++
        continue
      }
      const start = c
      while (c < size && best[r * size + c]) c++
      parts.push(`M${start + quiet} ${r + quiet}h${c - start}v1h-${c - start}z`)
    }
  }
  return { size: size + quiet * 2, quiet, path: parts.join('') }
}
