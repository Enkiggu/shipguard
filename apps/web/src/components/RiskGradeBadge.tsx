import React from 'react';
import { cn } from '../lib/utils';

interface Props {
  grade: string;
  score?: number;
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

export function RiskGradeBadge({ grade, score, size = 'md', className }: Props) {
  const g = (grade || 'A').toUpperCase();

  const colorStyles: Record<string, { bg: string; text: string; border: string; glow: string }> = {
    A: {
      bg: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
      text: 'text-emerald-400',
      border: 'border-emerald-500/30',
      glow: 'shadow-emerald-500/20',
    },
    B: {
      bg: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
      text: 'text-blue-400',
      border: 'border-blue-500/30',
      glow: 'shadow-blue-500/20',
    },
    C: {
      bg: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
      text: 'text-amber-400',
      border: 'border-amber-500/30',
      glow: 'shadow-amber-500/20',
    },
    D: {
      bg: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
      text: 'text-orange-400',
      border: 'border-orange-500/30',
      glow: 'shadow-orange-500/20',
    },
    F: {
      bg: 'bg-red-500/15 text-red-400 border-red-500/30',
      text: 'text-red-400',
      border: 'border-red-500/30',
      glow: 'shadow-red-500/20',
    },
  };

  const current = colorStyles[g] || colorStyles.A;

  const sizeClasses = {
    sm: 'w-7 h-7 text-xs font-bold rounded-md',
    md: 'w-10 h-10 text-base font-bold rounded-lg',
    lg: 'w-14 h-14 text-2xl font-extrabold rounded-xl shadow-lg',
  };

  return (
    <div className={cn('inline-flex items-center gap-2.5', className)}>
      <div
        className={cn(
          'flex items-center justify-center border transition-transform hover:scale-105',
          current.bg,
          current.border,
          sizeClasses[size]
        )}
      >
        {g}
      </div>
      {score !== undefined && (
        <div className="flex flex-col">
          <span className="text-xs text-slate-400 font-medium leading-none">Risk Score</span>
          <span className={cn('text-sm font-semibold tracking-tight', current.text)}>
            {score} <span className="text-xs text-slate-500 font-normal">/ 100</span>
          </span>
        </div>
      )}
    </div>
  );
}
