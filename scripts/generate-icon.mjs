#!/usr/bin/env node
"use strict";

import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, "..", "media", "icon.png");

const CRC_TABLE = (() => {
  const tbl = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    tbl[n] = c >>> 0;
  }
  return tbl;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePngRgba(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // filter None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = zlib.deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", idat),
    pngChunk("IEND", Buffer.alloc(0))
  ]);
}

function clamp01(v) {
  return v < 0 ? 0 : v > 1 ? 1 : v;
}

function mix(a, b, t) {
  return a + (b - a) * t;
}

function smoothstep(e0, e1, x) {
  const t = clamp01((x - e0) / (e1 - e0));
  return t * t * (3 - 2 * t);
}

function sdRoundedRect(px, py, cx, cy, hw, hh, r) {
  const qx = Math.abs(px - cx) - hw + r;
  const qy = Math.abs(py - cy) - hh + r;
  const out = Math.hypot(Math.max(qx, 0), Math.max(qy, 0));
  const ins = Math.min(Math.max(qx, qy), 0);
  return out + ins - r;
}

function sdSegment(px, py, ax, ay, bx, by) {
  const pax = px - ax;
  const pay = py - ay;
  const bax = bx - ax;
  const bay = by - ay;
  const h = clamp01((pax * bax + pay * bay) / (bax * bax + bay * bay));
  return Math.hypot(pax - bax * h, pay - bay * h);
}

function sdPolygon(px, py, pts) {
  let d = Infinity;
  let inside = false;
  const n = pts.length;
  for (let i = 0, j = n - 1; i < n; j = i++) {
    const [xi, yi] = pts[i];
    const [xj, yj] = pts[j];
    const segDist = sdSegment(px, py, xi, yi, xj, yj);
    if (segDist < d) d = segDist;
    const intersect = ((yi > py) !== (yj > py)) &&
      (px < ((xj - xi) * (py - yi)) / (yj - yi) + xi);
    if (intersect) inside = !inside;
  }
  return inside ? -d : d;
}

function blendPixel(dst, r, g, b, a) {
  const alpha = clamp01(a);
  dst[0] = mix(dst[0], r, alpha);
  dst[1] = mix(dst[1], g, alpha);
  dst[2] = mix(dst[2], b, alpha);
}

// Crisp 128x128 dark-slate + emerald-cyan geometric shield & key icon (4x4 supersampled)
function renderIcon(size = 128) {
  const rgba = Buffer.alloc(size * size * 4);

  // Shield polygon in [0..128] space
  const shieldOuter = [
    [64, 15],
    [104, 30],
    [104, 63],
    [96, 85],
    [81, 102],
    [64, 113],
    [47, 102],
    [32, 85],
    [24, 63],
    [24, 30]
  ];
  const shieldInner = [
    [64, 24],
    [95, 36],
    [95, 62],
    [88, 80],
    [76, 94],
    [64, 103],
    [52, 94],
    [40, 80],
    [33, 62],
    [33, 36]
  ];

  const samples = 4;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let sr = 0;
      let sg = 0;
      let sb = 0;
      let sa = 0;

      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const px = x + (sx + 0.5) / samples;
          const py = y + (sy + 0.5) / samples;

          const dTile = sdRoundedRect(px, py, 64, 64, 60, 60, 24);
          const tileAlpha = 1 - smoothstep(-0.7, 0.7, dTile);
          if (tileAlpha <= 0) continue;

          // Dark slate radial gradient background (#0b131e -> #132236)
          const gradT = clamp01((px * 0.45 + py * 0.75) / 145);
          const glowDist = Math.hypot(px - 64, py - 54);
          const glow = Math.exp(-(glowDist * glowDist) / (2 * 38 * 38));
          const col = [
            mix(11, 18, gradT) + glow * 8,
            mix(19, 34, gradT) + glow * 28,
            mix(30, 52, gradT) + glow * 32
          ];

          // Subtle inner tile border
          const borderMask = smoothstep(-2.4, -1.2, dTile) * (1 - smoothstep(-0.8, 0.2, dTile));
          blendPixel(col, 45, 212, 191, borderMask * 0.28);

          // Shield fill & emerald-cyan metallic rim
          const dOuter = sdPolygon(px, py, shieldOuter);
          const dInner = sdPolygon(px, py, shieldInner);
          const outerCov = 1 - smoothstep(-0.6, 0.6, dOuter);
          const innerCov = 1 - smoothstep(-0.6, 0.6, dInner);

          // Gradient across shield: emerald (#10b981) -> cyan (#06b6d4)
          const st = clamp01((px - 24) / 80 * 0.65 + (py - 15) / 98 * 0.35);
          const rimR = mix(16, 6, st);
          const rimG = mix(185, 182, st);
          const rimB = mix(129, 212, st);

          // Outer shield body
          blendPixel(col, rimR, rimG, rimB, outerCov);

          // Inner dark shield recess
          const recessR = mix(12, 16, st);
          const recessG = mix(24, 33, st);
          const recessB = mix(38, 49, st);
          blendPixel(col, recessR, recessG, recessB, innerCov);

          // Subtle diagonal highlight on right half of shield
          if (px > 64) {
            blendPixel(col, 34, 211, 238, innerCov * 0.08);
          }

          // Geometric Key inside the shield (ring + shaft + two teeth)
          const ringDist = Math.abs(Math.hypot(px - 64, py - 51) - 10.5) - 3.6;
          const shaftDist = sdSegment(px, py, 64, 62, 64, 86) - 3.5;
          const tooth1Dist = sdSegment(px, py, 64, 74, 75, 74) - 3.0;
          const tooth2Dist = sdSegment(px, py, 64, 82, 72, 82) - 3.0;
          const keyDist = Math.min(ringDist, shaftDist, tooth1Dist, tooth2Dist);
          const keyCov = 1 - smoothstep(-0.55, 0.55, keyDist);

          // Key fill: bright mint-cyan gradient (#a7f3d0 -> #67e8f9)
          const kt = clamp01((py - 38) / 52);
          const keyR = mix(167, 103, kt);
          const keyG = mix(243, 232, kt);
          const keyB = mix(208, 249, kt);
          blendPixel(col, keyR, keyG, keyB, keyCov);

          // Three crisp JWT-segment accent dots at bottom corners of tile
          const dot1 = Math.hypot(px - 22, py - 106) - 3.2;
          const dot2 = Math.hypot(px - 31, py - 106) - 3.2;
          const dot3 = Math.hypot(px - 106, py - 106) - 3.2;
          blendPixel(col, 16, 185, 129, (1 - smoothstep(-0.5, 0.5, dot1)) * 0.85);
          blendPixel(col, 6, 182, 212, (1 - smoothstep(-0.5, 0.5, dot2)) * 0.85);
          blendPixel(col, 56, 189, 248, (1 - smoothstep(-0.5, 0.5, dot3)) * 0.85);

          sr += col[0] * tileAlpha;
          sg += col[1] * tileAlpha;
          sb += col[2] * tileAlpha;
          sa += tileAlpha;
        }
      }

      const inv = 1 / (samples * samples);
      const alpha = sa * inv;
      const idx = (y * size + x) * 4;
      if (alpha > 0) {
        rgba[idx] = Math.round(clamp01((sr / sa) / 255) * 255);
        rgba[idx + 1] = Math.round(clamp01((sg / sa) / 255) * 255);
        rgba[idx + 2] = Math.round(clamp01((sb / sa) / 255) * 255);
        rgba[idx + 3] = Math.round(clamp01(alpha) * 255);
      } else {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
      }
    }
  }

  return encodePngRgba(size, size, rgba);
}

const png = renderIcon(128);
fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
fs.writeFileSync(OUT_PATH, png);
console.log(JSON.stringify({ ok: true, path: OUT_PATH, bytes: png.length }, null, 2));
