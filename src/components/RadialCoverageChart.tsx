'use client';

import React, { useState } from 'react';

export interface RadialLayer {
  label: string;
  value: number;
  max: number;
  color: string;
  description: string;
}

interface RadialCoverageChartProps {
  layers: RadialLayer[];
  centerLabel?: string;
  centerValue?: string;
  width?: number;
  height?: number;
}

function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
}

function describeRadarPolygon(cx: number, cy: number, r: number, segments: number, offset: number = -90) {
  const points: string[] = [];
  for (let i = 0; i < segments; i++) {
    const angle = (360 / segments) * i + offset;
    const p = polarToCartesian(cx, cy, r, angle);
    points.push(`${p.x},${p.y}`);
  }
  return points.join(' ');
}

export default function RadialCoverageChart({
  layers,
  centerLabel,
  centerValue,
  width = 240,
  height = 240,
}: RadialCoverageChartProps) {
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const cx = width / 2;
  const cy = height / 2;
  const maxR = Math.min(cx, cy) - 24;
  const segments = Math.max(layers.length, 3);

  if (layers.length === 0) return null;

  // Build the actual data polygon by interpolating each layer's ratio
  const dataPoints = layers.map((layer, i) => {
    const angle = (360 / segments) * i - 90;
    const ratio = Math.max(0.06, Math.min(1, layer.value / Math.max(layer.max, 1)));
    const r = ratio * maxR;
    const p = polarToCartesian(cx, cy, r, angle);
    return `${p.x},${p.y}`;
  }).join(' ');

  const hasAnyThreat = layers.some(l => l.value > 0);

  return (
    <div className="relative inline-block select-none">
      <svg width={width} height={height} className="overflow-visible">
        <defs>
          {/* Radial Gradient for Data Surface */}
          <radialGradient id="radarThreatGlow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor={hasAnyThreat ? '#ef4444' : '#10b981'} stopOpacity="0.45" />
            <stop offset="70%" stopColor={hasAnyThreat ? '#dc2626' : '#059669'} stopOpacity="0.25" />
            <stop offset="100%" stopColor={hasAnyThreat ? '#b91c1c' : '#047857'} stopOpacity="0.05" />
          </radialGradient>

          {/* Tactical Glow Filter */}
          <filter id="radarPointGlow" x="-50%" y="-50%" width="200%" height="200%">
            <feGaussianBlur stdDeviation="3" result="coloredBlur" />
            <feMerge>
              <feMergeNode in="coloredBlur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Concentric radar rings with varying opacities */}
        {[0.25, 0.5, 0.75, 1.0].map((frac, idx) => (
          <g key={frac}>
            <polygon
              points={describeRadarPolygon(cx, cy, maxR * frac, segments)}
              fill="none"
              stroke={idx === 3 ? 'rgba(255,255,255,0.18)' : 'rgba(255,255,255,0.06)'}
              strokeWidth={idx === 3 ? 1.5 : 1}
              strokeDasharray={idx === 3 ? 'none' : '3 3'}
            />
            {/* Range markers on top axis */}
            <text
              x={cx + 3}
              y={cy - maxR * frac + 8}
              fill="rgba(255,255,255,0.3)"
              className="font-mono text-[7px] pointer-events-none select-none"
            >
              {Math.round(frac * 100)}%
            </text>
          </g>
        ))}

        {/* Axis spokes from center to each node */}
        {Array.from({ length: segments }).map((_, i) => {
          const angle = (360 / segments) * i - 90;
          const end = polarToCartesian(cx, cy, maxR, angle);
          return (
            <line
              key={i}
              x1={cx}
              y1={cy}
              x2={end.x}
              y2={end.y}
              stroke="rgba(255,255,255,0.12)"
              strokeWidth={1}
            />
          );
        })}

        {/* Center Crosshairs */}
        <line x1={cx - 10} y1={cy} x2={cx + 10} y2={cy} stroke="rgba(255,255,255,0.25)" strokeWidth={1} />
        <line x1={cx} y1={cy - 10} x2={cx} y2={cy + 10} stroke="rgba(255,255,255,0.25)" strokeWidth={1} />

        {/* Dynamic Threat Area Data Polygon */}
        <polygon
          points={dataPoints}
          fill="url(#radarThreatGlow)"
          stroke={hasAnyThreat ? '#ef4444' : '#10b981'}
          strokeWidth={2}
          strokeLinejoin="round"
          className="transition-all duration-300"
          style={{
            filter: hasAnyThreat ? 'drop-shadow(0 0 10px rgba(239,68,68,0.5))' : 'drop-shadow(0 0 8px rgba(16,185,129,0.4))',
          }}
        />

        {/* Layer Data Points & Labels */}
        {layers.map((layer, i) => {
          const angle = (360 / segments) * i - 90;
          const ratio = Math.max(0.06, Math.min(1, layer.value / Math.max(layer.max, 1)));
          const r = ratio * maxR;
          const p = polarToCartesian(cx, cy, r, angle);
          const isHovered = activeIndex === i;
          const labelPos = polarToCartesian(cx, cy, maxR + 14, angle);
          const hasValue = layer.value > 0;

          return (
            <g key={i} className="cursor-pointer">
              {/* Pulsing ring if value > 0 */}
              {hasValue && (
                <circle
                  cx={p.x}
                  cy={p.y}
                  r={isHovered ? 10 : 7}
                  fill="none"
                  stroke={layer.color}
                  strokeWidth={1.5}
                  className="animate-ping opacity-60"
                />
              )}

              {/* Data circle */}
              <circle
                cx={p.x}
                cy={p.y}
                r={isHovered ? 6 : hasValue ? 4.5 : 3}
                fill={layer.color}
                stroke={isHovered ? '#ffffff' : hasValue ? '#ffffff88' : 'transparent'}
                strokeWidth={isHovered ? 2 : 1}
                className="transition-all duration-200"
                style={{
                  filter: isHovered || hasValue ? `drop-shadow(0 0 8px ${layer.color})` : 'none',
                }}
                onMouseEnter={() => setActiveIndex(i)}
                onMouseLeave={() => setActiveIndex(null)}
              />

              {/* Perimeter Axis Label */}
              <text
                x={labelPos.x}
                y={labelPos.y}
                textAnchor="middle"
                dominantBaseline="middle"
                className={`font-mono text-[8px] font-bold tracking-wider select-none pointer-events-none transition-colors ${
                  isHovered ? 'fill-white' : hasValue ? 'fill-red-300' : 'fill-gray-400'
                }`}
              >
                {layer.label.toUpperCase()}
              </text>
            </g>
          );
        })}

        {/* Center Telemetry Display */}
        <circle cx={cx} cy={cy} r={26} fill="#09090b" stroke="rgba(255,255,255,0.2)" strokeWidth={1} />
        {centerValue && (
          <text
            x={cx}
            y={cy - 2}
            textAnchor="middle"
            dominantBaseline="middle"
            className="fill-white font-black font-mono tracking-tighter"
            style={{ fontSize: '13px' }}
          >
            {centerValue}
          </text>
        )}
        {centerLabel && (
          <text
            x={cx}
            y={cy + 12}
            textAnchor="middle"
            dominantBaseline="middle"
            className="fill-gray-400 font-mono tracking-widest uppercase text-[7px]"
          >
            {centerLabel}
          </text>
        )}
      </svg>

      {/* Floating Tactical Tooltip */}
      {activeIndex !== null && layers[activeIndex] && (
        <div
          className="absolute z-[100] bg-black/95 border border-red-500/50 rounded-lg px-3 py-2 shadow-[0_0_25px_rgba(0,0,0,0.9)] pointer-events-none backdrop-blur-md"
          style={{
            left: '50%',
            top: '-12px',
            transform: 'translate(-50%, -100%)',
            minWidth: '180px',
          }}
        >
          <div className="flex items-center justify-between gap-2 border-b border-white/10 pb-1 mb-1.5">
            <div className="flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full animate-pulse" style={{ backgroundColor: layers[activeIndex].color }} />
              <span className="text-[10px] font-bold uppercase tracking-wider text-white font-mono">
                {layers[activeIndex].label}
              </span>
            </div>
            <span className="text-[10px] font-black text-red-400 font-mono">
              {layers[activeIndex].value} DETECTED
            </span>
          </div>
          <div className="text-[9px] text-gray-400 font-mono leading-tight">
            {layers[activeIndex].description}
          </div>
        </div>
      )}
    </div>
  );
}
