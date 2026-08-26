import React from 'react';
import { cn } from '../lib/utils';

interface Props {
  title: string;
  value: string | number;
  subtitle?: string;
  icon: React.ReactNode;
  trend?: string;
  trendDirection?: 'up' | 'down' | 'neutral';
  color?: 'primary' | 'red' | 'orange' | 'emerald' | 'amber';
  className?: string;
}

export function MetricCard({
  title,
  value,
  subtitle,
  icon,
  trend,
  trendDirection,
  color = 'primary',
  className,
}: Props) {
  const colorMap = {
    primary: 'border-sky-500/20 text-sky-400 bg-sky-500/10',
    red: 'border-red-500/20 text-red-400 bg-red-500/10',
    orange: 'border-orange-500/20 text-orange-400 bg-orange-500/10',
    emerald: 'border-emerald-500/20 text-emerald-400 bg-emerald-500/10',
    amber: 'border-amber-500/20 text-amber-400 bg-amber-500/10',
  };

  return (
    <div
      className={cn(
        'p-5 rounded-xl bg-slate-900/70 border border-slate-800/80 shadow-md backdrop-blur-sm flex flex-col justify-between transition-all hover:border-slate-700',
        className
      )}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs font-semibold text-slate-400 tracking-wider uppercase">{title}</span>
        <div className={cn('p-2.5 rounded-lg border', colorMap[color])}>{icon}</div>
      </div>

      <div className="mt-4 flex items-baseline justify-between">
        <span className="text-3xl font-extrabold text-slate-100 tracking-tight font-mono">{value}</span>
        {trend && (
          <span
            className={cn(
              'text-xs font-semibold px-2 py-0.5 rounded',
              trendDirection === 'up' && 'text-red-400 bg-red-500/10',
              trendDirection === 'down' && 'text-emerald-400 bg-emerald-500/10',
              trendDirection === 'neutral' && 'text-slate-400 bg-slate-800'
            )}
          >
            {trend}
          </span>
        )}
      </div>

      {subtitle && <p className="mt-1 text-xs text-slate-500 font-medium">{subtitle}</p>}
    </div>
  );
}
