import React, { useMemo } from "react";
import type { WalletNetwork } from "../types";

interface AddressVisualProps {
  address: string;
  network: WalletNetwork;
  size?: number;
}

/**
 * Deterministic inline SVG visual matrix fingerprint derived strictly from
 * the public Bech32m address string (no network requests, no external libs).
 */
export const AddressVisual: React.FC<AddressVisualProps> = ({
  address,
  network,
  size = 188,
}) => {
  const cells = useMemo(() => {
    const grid = 15;
    // FNV-1a style deterministic bit expansion over address characters
    let h1 = 0x811c9dc5;
    let h2 = 0x01000193;
    for (let i = 0; i < address.length; i++) {
      const c = address.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 0x01000193) >>> 0;
      h2 = Math.imul(h2 ^ (c + i * 31), 0x85ebca6b) >>> 0;
    }

    const matrix: boolean[][] = Array.from({ length: grid }, () =>
      Array<boolean>(grid).fill(false)
    );

    const drawFinder = (ox: number, oy: number) => {
      for (let dy = 0; dy < 5; dy++) {
        for (let dx = 0; dx < 5; dx++) {
          const border = dx === 0 || dx === 4 || dy === 0 || dy === 4;
          const center = dx === 2 && dy === 2;
          matrix[oy + dy][ox + dx] = border || center;
        }
      }
    };

    // Three QR-style orientation finder blocks
    drawFinder(0, 0);
    drawFinder(grid - 5, 0);
    drawFinder(0, grid - 5);

    const inFinder = (x: number, y: number) =>
      (x < 6 && y < 6) ||
      (x >= grid - 6 && y < 6) ||
      (x < 6 && y >= grid - 6);

    let seed = (h1 ^ (h2 << 1)) >>> 0;
    for (let y = 0; y < grid; y++) {
      for (let x = 0; x < grid; x++) {
        if (inFinder(x, y)) continue;
        // Deterministic PRNG step mixed with address char
        const charByte = address.charCodeAt((y * grid + x) % Math.max(1, address.length));
        seed = (Math.imul(seed ^ charByte, 1664525) + 1013904223) >>> 0;
        matrix[y][x] = ((seed >>> 24) & 1) === 1;
      }
    }
    return matrix;
  }, [address]);

  const accent = network === "Devnet" ? "#22d3ee" : "#10b981";
  const accentSoft = network === "Devnet" ? "#0891b2" : "#059669";
  const grid = cells.length;
  const pad = 12;
  const cellPx = (size - pad * 2) / grid;

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${size} ${size}`}
      role="img"
      aria-label={`Visual fingerprint for ${network} address`}
      className="address-visual-svg"
    >
      <rect
        x={0}
        y={0}
        width={size}
        height={size}
        rx={14}
        fill="#070c17"
        stroke={accent}
        strokeOpacity={0.35}
        strokeWidth={1.5}
      />
      {cells.map((row, y) =>
        row.map((active, x) => {
          if (!active) return null;
          const isCorner =
            (x < 5 && y < 5) ||
            (x >= grid - 5 && y < 5) ||
            (x < 5 && y >= grid - 5);
          return (
            <rect
              key={`${x}-${y}`}
              x={pad + x * cellPx + 0.6}
              y={pad + y * cellPx + 0.6}
              width={Math.max(1, cellPx - 1.2)}
              height={Math.max(1, cellPx - 1.2)}
              rx={isCorner ? 2.2 : 1.8}
              fill={isCorner ? accent : accentSoft}
              fillOpacity={isCorner ? 0.95 : 0.82}
            />
          );
        })
      )}
    </svg>
  );
};
