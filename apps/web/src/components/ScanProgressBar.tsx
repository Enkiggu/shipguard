import React from 'react';
import { ScanStatus } from '../lib/types';
import { cn } from '../lib/utils';
import { Loader2, CheckCircle2, XCircle, Clock } from 'lucide-react';

interface Props {
  status: ScanStatus;
  progress: number;
  currentStep?: string;
  className?: string;
}

export function ScanProgressBar({ status, progress, currentStep, className }: Props) {
  const isRunning =
    status !== 'COMPLETED' && status !== 'FAILED' && status !== 'CANCELLED';

  return (
    <div className={cn('flex flex-col gap-2 p-3.5 bg-slate-900/60 border border-slate-800 rounded-lg', className)}>
      <div className="flex items-center justify-between text-xs">
        <div className="flex items-center gap-2">
          {isRunning ? (
            <Loader2 className="w-4 h-4 text-sky-400 animate-spin" />
          ) : status === 'COMPLETED' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          ) : (
            <XCircle className="w-4 h-4 text-red-400" />
          )}
          <span className="font-semibold text-slate-200 uppercase tracking-wider">{status}</span>
        </div>
        <span className="font-mono text-sky-400 font-bold">{progress}%</span>
      </div>

      <div className="w-full bg-slate-800 h-2 rounded-full overflow-hidden">
        <div
          className={cn(
            'h-full transition-all duration-500 rounded-full',
            status === 'COMPLETED'
              ? 'bg-emerald-500'
              : status === 'FAILED'
              ? 'bg-red-500'
              : 'bg-gradient-to-r from-sky-500 to-indigo-500'
          )}
          style={{ width: `${Math.min(Math.max(progress, 5), 100)}%` }}
        />
      </div>

      {currentStep && (
        <div className="flex items-center gap-1.5 text-xs text-slate-400 truncate">
          <Clock className="w-3.5 h-3.5 shrink-0 text-slate-500" />
          <span className="truncate font-mono">{currentStep}</span>
        </div>
      )}
    </div>
  );
}
