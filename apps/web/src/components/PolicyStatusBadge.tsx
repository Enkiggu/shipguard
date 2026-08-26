import React from 'react';
import { cn } from '../lib/utils';
import { CheckCircle2, AlertTriangle, XCircle } from 'lucide-react';

interface Props {
  status: 'PASS' | 'WARN' | 'FAIL' | string;
  className?: string;
}

export function PolicyStatusBadge({ status, className }: Props) {
  const s = (status || 'PASS').toUpperCase();

  switch (s) {
    case 'PASS':
      return (
        <span
          className={cn(
            'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20',
            className
          )}
        >
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
          PASSED
        </span>
      );
    case 'WARN':
      return (
        <span
          className={cn(
            'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold bg-amber-500/10 text-amber-400 border border-amber-500/20',
            className
          )}
        >
          <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
          WARNING
        </span>
      );
    case 'FAIL':
    default:
      return (
        <span
          className={cn(
            'inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-semibold bg-red-500/10 text-red-400 border border-red-500/20',
            className
          )}
        >
          <XCircle className="w-3.5 h-3.5 text-red-400" />
          FAILED
        </span>
      );
  }
}
