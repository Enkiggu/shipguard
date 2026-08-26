import React from 'react';
import { Severity } from '../lib/types';
import { cn } from '../lib/utils';
import { ShieldAlert, AlertTriangle, AlertCircle, Info, HelpCircle } from 'lucide-react';

interface Props {
  severity: Severity;
  className?: string;
  showIcon?: boolean;
}

export function SeverityBadge({ severity, className, showIcon = true }: Props) {
  const sev = (severity || 'UNKNOWN').toUpperCase();

  const styles: Record<string, { bg: string; text: string; border: string; icon: React.ReactNode }> = {
    CRITICAL: {
      bg: 'bg-red-500/10 text-red-400 border-red-500/30 dark:bg-red-950/40 dark:text-red-300 dark:border-red-800/60',
      text: 'CRITICAL',
      border: 'border-red-500/30',
      icon: <ShieldAlert className="w-3.5 h-3.5 text-red-500" />,
    },
    HIGH: {
      bg: 'bg-orange-500/10 text-orange-400 border-orange-500/30 dark:bg-orange-950/40 dark:text-orange-300 dark:border-orange-800/60',
      text: 'HIGH',
      border: 'border-orange-500/30',
      icon: <AlertTriangle className="w-3.5 h-3.5 text-orange-500" />,
    },
    MEDIUM: {
      bg: 'bg-amber-500/10 text-amber-400 border-amber-500/30 dark:bg-amber-950/40 dark:text-amber-300 dark:border-amber-800/60',
      text: 'MEDIUM',
      border: 'border-amber-500/30',
      icon: <AlertCircle className="w-3.5 h-3.5 text-amber-500" />,
    },
    LOW: {
      bg: 'bg-blue-500/10 text-blue-400 border-blue-500/30 dark:bg-blue-950/40 dark:text-blue-300 dark:border-blue-800/60',
      text: 'LOW',
      border: 'border-blue-500/30',
      icon: <Info className="w-3.5 h-3.5 text-blue-400" />,
    },
    UNKNOWN: {
      bg: 'bg-slate-500/10 text-slate-400 border-slate-500/30 dark:bg-slate-900/40 dark:text-slate-400 dark:border-slate-800',
      text: 'UNKNOWN',
      border: 'border-slate-500/30',
      icon: <HelpCircle className="w-3.5 h-3.5 text-slate-400" />,
    },
  };

  const style = styles[sev] || styles.UNKNOWN;

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-semibold border tracking-wide uppercase',
        style.bg,
        className
      )}
    >
      {showIcon && style.icon}
      {style.text}
    </span>
  );
}
