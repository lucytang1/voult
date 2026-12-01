#!/usr/bin/env node
// Validates the tray icon before it is compiled into the launcher.
//
// Why this exists: macOS renders the tray icon as a *template image*. The
// system throws the RGB channels away and uses the alpha channel as a stencil,
// then paints it in the menu-bar foreground colour. That makes two mistakes
// invisible in an image viewer but fatal in the menu bar:
//
//   1. Painting the bolt's crack instead of leaving it transparent (a second
//      black path, or a white bolt with a black crack) closes the gap and the
//      mark collapses into one solid blob.
//   2. Leaving a background rectangle makes the whole tile opaque, so the icon
//      is a black square.
//
// Both produce a file that still "looks right" in Inkscape, so the check runs
// on the built asset. The PNG decoder below is deliberately dependency-free
// (Node's zlib only) to keep the release path honest.
//
// Usage: node scripts/check-tray-icon.mjs [path-to-png]

import { readFileSync } from "node:fs";
import { inflateSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";

const EXPECTED_WIDTH = 112;
const EXPECTED_HEIGHT = 144;
// The bolt fills about a third of its bounding box; the crack is the rest. A
// closed crack (a second black path painted over the gap) pushes that to ~50%,
// and a background tile to ~100%. Tuned to this mark — raise the ceiling if a
// redesign is legitimately heavier, but check the preview first.
const MIN_INK_COVERAGE = 0.15;
const MAX_INK_COVERAGE = 0.45;

/** Decode an 8-bit RGB/RGBA/gray PNG into { width, height, rgba }. */
function decodePng(buffer) {
  const signature = "89504e470d0a1a0a";
  if (buffer.subarray(0, 8).toString("hex") !== signature) {
    throw new Error("not a PNG file");
  }

  let offset = 8;
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  const idat = [];

  while (offset < buffer.length) {
    const length = buffer.readUInt32BE(offset);
    const type = buffer.subarray(offset + 4, offset + 8).toString("ascii");
    const data = buffer.subarray(offset + 8, offset + 8 + length);
    offset += 12 + length; // length + type + data + crc

    if (type === "IHDR") {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      if (data[12] !== 0) throw new Error("interlaced PNGs are not supported");
    } else if (type === "IDAT") {
      idat.push(data);
    } else if (type === "IEND") {
      break;
    }
  }

  const channels = { 0: 1, 2: 3, 4: 2, 6: 4 }[colorType];
  if (bitDepth !== 8 || channels === undefined) {
    throw new Error(`unsupported PNG format (bit depth ${bitDepth}, color type ${colorType})`);
  }

  const raw = inflateSync(Buffer.concat(idat));
  const stride = width * channels;
  const pixels = Buffer.alloc(stride * height);
  let pos = 0;

  // Undo the per-scanline filter (PNG spec §9). Only these five exist.
  for (let y = 0; y < height; y += 1) {
    const filter = raw[pos];
    pos += 1;
    const row = raw.subarray(pos, pos + stride);
    pos += stride;
    const out = pixels.subarray(y * stride, (y + 1) * stride);
    const prev = y === 0 ? null : pixels.subarray((y - 1) * stride, y * stride);

    for (let i = 0; i < stride; i += 1) {
      const left = i >= channels ? out[i - channels] : 0;
      const up = prev ? prev[i] : 0;
      const upLeft = prev && i >= channels ? prev[i - channels] : 0;
      switch (filter) {
        case 0:
          out[i] = row[i];
          break;
        case 1:
          out[i] = (row[i] + left) & 0xff;
          break;
        case 2:
          out[i] = (row[i] + up) & 0xff;
          break;
        case 3:
          out[i] = (row[i] + ((left + up) >> 1)) & 0xff;
          break;
        case 4: {
          // Paeth predictor: pick whichever neighbour the gradient is closest to.
          const p = left + up - upLeft;
          const pa = Math.abs(p - left);
          const pb = Math.abs(p - up);
          const pc = Math.abs(p - upLeft);
          const predicted = pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft;
          out[i] = (row[i] + predicted) & 0xff;
          break;
        }
        default:
          throw new Error(`unknown PNG filter ${filter} on row ${y}`);
      }
    }
  }

  const rgba = Buffer.alloc(width * height * 4);
  for (let i = 0; i < width * height; i += 1) {
    const src = i * channels;
    const dst = i * 4;
    if (channels === 1) {
      rgba[dst] = rgba[dst + 1] = rgba[dst + 2] = pixels[src];
      rgba[dst + 3] = 255;
    } else if (channels === 2) {
      rgba[dst] = rgba[dst + 1] = rgba[dst + 2] = pixels[src];
      rgba[dst + 3] = pixels[src + 1];
    } else {
      rgba[dst] = pixels[src];
      rgba[dst + 1] = pixels[src + 1];
      rgba[dst + 2] = pixels[src + 2];
      rgba[dst + 3] = channels === 4 ? pixels[src + 3] : 255;
    }
  }

  return { width, height, rgba };
}

/** Count transparent regions that are fully enclosed by opaque pixels. */
function countHoles({ width, height, rgba }) {
  const transparent = (x, y) => rgba[(y * width + x) * 4 + 3] < 128;
  const seen = new Uint8Array(width * height);
  const stack = [];
  let holes = 0;

  // Flood the outside first: everything reachable from the border is background.
  for (let x = 0; x < width; x += 1) {
    stack.push([x, 0], [x, height - 1]);
  }
  for (let y = 0; y < height; y += 1) {
    stack.push([0, y], [width - 1, y]);
  }
  while (stack.length) {
    const [x, y] = stack.pop();
    if (x < 0 || y < 0 || x >= width || y >= height) continue;
    const index = y * width + x;
    if (seen[index] || !transparent(x, y)) continue;
    seen[index] = 1;
    stack.push([x + 1, y], [x - 1, y], [x, y + 1], [x, y - 1]);
  }

  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const index = y * width + x;
      if (seen[index] || !transparent(x, y)) continue;
      holes += 1;
      stack.push([x, y]);
      while (stack.length) {
        const [cx, cy] = stack.pop();
        if (cx < 0 || cy < 0 || cx >= width || cy >= height) continue;
        const ci = cy * width + cx;
        if (seen[ci] || !transparent(cx, cy)) continue;
        seen[ci] = 1;
        stack.push([cx + 1, cy], [cx - 1, cy], [cx, cy + 1], [cx, cy - 1]);
      }
    }
  }

  return holes;
}

function check(path) {
  const image = decodePng(readFileSync(path));
  const { width, height, rgba } = image;
  const problems = [];

  if (width !== EXPECTED_WIDTH || height !== EXPECTED_HEIGHT) {
    problems.push(`expected ${EXPECTED_WIDTH}x${EXPECTED_HEIGHT} px, got ${width}x${height}`);
  }

  let opaque = 0;
  let colored = 0;
  let minX = width;
  let minY = height;
  let maxX = -1;
  let maxY = -1;

  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const i = (y * width + x) * 4;
      const [r, g, b, a] = [rgba[i], rgba[i + 1], rgba[i + 2], rgba[i + 3]];
      if (a === 0) continue;
      if (r !== 0 || g !== 0 || b !== 0) colored += 1;
      if (a === 255) opaque += 1;
      minX = Math.min(minX, x);
      minY = Math.min(minY, y);
      maxX = Math.max(maxX, x);
      maxY = Math.max(maxY, y);
    }
  }

  if (opaque === 0) problems.push("the glyph is fully transparent — nothing would render");
  if (colored > 0) {
    problems.push(`${colored} visible pixels are not pure black — export the shape with fill #000000`);
  }
  if (minX < 1 || minY < 1 || maxX > width - 2 || maxY > height - 2) {
    problems.push(`glyph touches the canvas edge (bbox ${minX},${minY} → ${maxX},${maxY})`);
  }

  // The bolt's crack is negative space, so a faithful export leaves a big share
  // of the bounding box transparent. A solid fill is what you get when the
  // crack is painted shut or a background tile is left behind.
  let ink = 0;
  for (let y = minY; y <= maxY; y += 1) {
    for (let x = minX; x <= maxX; x += 1) {
      if (rgba[(y * width + x) * 4 + 3] > 127) ink += 1;
    }
  }
  const area = (maxX - minX + 1) * (maxY - minY + 1);
  const coverage = ink / area;
  if (coverage > MAX_INK_COVERAGE) {
    problems.push(
      `the glyph fills ${(coverage * 100).toFixed(0)}% of its bounding box (limit ` +
        `${(MAX_INK_COVERAGE * 100).toFixed(0)}%) — the crack is filled in instead of transparent, ` +
        "or an opaque background is left in",
    );
  } else if (coverage < MIN_INK_COVERAGE) {
    problems.push(`the glyph covers only ${(coverage * 100).toFixed(0)}% of its bounding box — almost nothing renders`);
  }

  const bbox = `${minX},${minY} → ${maxX},${maxY}`;
  if (problems.length > 0) {
    console.error(`tray icon check failed for ${path}`);
    for (const problem of problems) console.error(`  - ${problem}`);
    return 1;
  }

  const holes = countHoles(image);
  console.log(
    `tray icon ok: ${width}x${height} px, ink ${(coverage * 100).toFixed(0)}% of bbox ` +
      `${bbox}, ${holes} enclosed holes`,
  );
  return 0;
}

const here = dirname(fileURLToPath(import.meta.url));
const target = process.argv[2] ?? resolve(here, "../launcher/assets/voult.png");
process.exit(check(target));
