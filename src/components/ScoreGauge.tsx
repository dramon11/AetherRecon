import React from 'react';
import type { RiskGrade } from '../../shared/types';

interface ScoreGaugeProps {
  score: number;
  grade: RiskGrade;
  size?: number;
  label?: string;
}

export function gradeColorClass(grade: RiskGrade): string {
  switch (grade) {
    case 'A':
      return 'text-emerald-600 dark:text-emerald-400';
    case 'B':
      return 'text-sky-600 dark:text-sky-400';
    case 'C':
      return 'text-amber-600 dark:text-amber-400';
    case 'D':
      return 'text-orange-600 dark:text-orange-400';
    default:
      return 'text-rose-600 dark:text-rose-400';
  }
}

export function scoreStrokeHex(score: number): string {
  if (score >= 90) return '#10B981';
  if (score >= 80) return '#0EA5E9';
  if (score >= 70) return '#F59E0B';
  if (score >= 60) return '#F97316';
  return '#EF4444';
}

export function scoreBarBg(score: number): string {
  if (score >= 85) return 'bg-emerald-500';
  if (score >= 65) return 'bg-amber-500';
  return 'bg-rose-500';
}

export function verdictTextClass(verdict: string): string {
  if (verdict === 'Comprometido') return 'text-rose-600 dark:text-rose-400 font-semibold';
  if (verdict === 'Sospechoso') return 'text-amber-600 dark:text-amber-400 font-semibold';
  return 'text-emerald-600 dark:text-emerald-400 font-semibold';
}

export function severityTextClass(severity: string): string {
  switch (severity) {
    case 'Crítico':
      return 'text-rose-600 dark:text-rose-400 font-semibold';
    case 'Alto':
      return 'text-orange-600 dark:text-orange-400 font-semibold';
    case 'Medio':
      return 'text-amber-600 dark:text-amber-400 font-medium';
    case 'Bajo':
      return 'text-sky-600 dark:text-sky-400';
    default:
      return 'text-slate-500 dark:text-slate-400';
  }
}

export const ScoreGauge: React.FC<ScoreGaugeProps> = ({ score, grade, size = 112, label }) => {
  const isCompact = size <= 64;
  const isMini = size <= 50;
  const strokeWidth = isMini ? 4.5 : isCompact ? 5 : Math.max(7, Math.round(size * 0.085));
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const offset = circumference - (clamped / 100) * circumference;

  const gradeTextClass = isMini
    ? 'text-sm font-bold leading-none'
    : isCompact
      ? 'text-lg font-bold leading-none'
      : 'text-3xl font-bold leading-none';

  const pctTextClass = isMini
    ? 'text-[9px] font-medium leading-none mt-0.5'
    : isCompact
      ? 'text-[10px] font-medium leading-none mt-0.5'
      : 'text-xs font-semibold leading-none mt-1.5';

  return (
    <div className="inline-flex flex-col items-center shrink-0">
      <div
        className="relative flex items-center justify-center"
        style={{ width: size, height: size }}
        role="img"
        aria-label={`Evaluación grado ${grade} con ${clamped}%`}
      >
        <svg width={size} height={size} className="-rotate-90">
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke="currentColor"
            strokeWidth={strokeWidth}
            className="text-slate-200 dark:text-slate-800"
          />
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={scoreStrokeHex(clamped)}
            strokeWidth={strokeWidth}
            strokeDasharray={circumference}
            strokeDashoffset={offset}
            strokeLinecap="round"
            className="transition-all duration-300"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className={`font-display tabular-nums ${gradeTextClass} ${gradeColorClass(grade)}`}>
            {grade}
          </span>
          <span className={`font-mono text-slate-600 dark:text-slate-300 tabular-nums ${pctTextClass}`}>
            {clamped}%
          </span>
        </div>
      </div>
      {label && (
        <span className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">{label}</span>
      )}
    </div>
  );
};
