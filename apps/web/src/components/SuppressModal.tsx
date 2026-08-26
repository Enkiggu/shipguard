'use client';

import React, { useState } from 'react';
import { X, ShieldAlert, Check } from 'lucide-react';

interface Props {
  isOpen: boolean;
  onClose: () => void;
  onConfirm: (reason: string, status: 'SUPPRESSED' | 'FALSE_POSITIVE') => Promise<void>;
  findingTitle: string;
  findingType: 'VULNERABILITY' | 'SECRET';
}

export function SuppressModal({ isOpen, onClose, onConfirm, findingTitle, findingType }: Props) {
  const [reason, setReason] = useState('');
  const [status, setStatus] = useState<'SUPPRESSED' | 'FALSE_POSITIVE'>('SUPPRESSED');
  const [loading, setLoading] = useState(false);

  if (!isOpen) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!reason.trim()) return;

    setLoading(true);
    try {
      await onConfirm(reason, status);
      onClose();
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm p-4">
      <div className="bg-slate-900 border border-slate-800 rounded-xl w-full max-w-lg shadow-2xl overflow-hidden animate-in fade-in zoom-in-95 duration-200">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2 text-slate-100 font-bold">
            <ShieldAlert className="w-5 h-5 text-amber-400" />
            <span>Triage Security Finding</span>
          </div>
          <button
            onClick={onClose}
            aria-label="Close dialog"
            className="p-1 rounded-md text-slate-400 hover:text-slate-200 hover:bg-slate-800"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <div>
            <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
              Target Finding
            </label>
            <p className="text-sm font-mono text-slate-200 bg-slate-950 p-2.5 rounded-lg border border-slate-800 break-all">
              {findingTitle}
            </p>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
              Resolution Action
            </label>
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setStatus('SUPPRESSED')}
                className={`p-3 rounded-lg border text-left text-xs font-semibold flex flex-col gap-1 transition-all ${
                  status === 'SUPPRESSED'
                    ? 'border-sky-500 bg-sky-500/10 text-sky-400'
                    : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'
                }`}
              >
                <span>Accept Risk (Suppress)</span>
                <span className="text-[11px] font-normal text-slate-500">
                  Compensating controls exist or risk is accepted.
                </span>
              </button>

              <button
                type="button"
                onClick={() => setStatus('FALSE_POSITIVE')}
                className={`p-3 rounded-lg border text-left text-xs font-semibold flex flex-col gap-1 transition-all ${
                  status === 'FALSE_POSITIVE'
                    ? 'border-amber-500 bg-amber-500/10 text-amber-400'
                    : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'
                }`}
              >
                <span>False Positive</span>
                <span className="text-[11px] font-normal text-slate-500">
                  Finding is not applicable to current runtime context.
                </span>
              </button>
            </div>
          </div>

          <div>
            <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
              Mandatory Audit Justification <span className="text-red-400">*</span>
            </label>
            <textarea
              required
              rows={3}
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Detail the technical justification, mitigating controls, or verification notes..."
              className="w-full p-3 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-600 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="flex items-center justify-end gap-3 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 rounded-lg text-xs font-semibold text-slate-400 hover:text-slate-200 hover:bg-slate-800 transition-colors"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={loading || !reason.trim()}
              className="px-4 py-2 rounded-lg text-xs font-semibold bg-sky-600 hover:bg-sky-500 text-white transition-colors disabled:opacity-50 flex items-center gap-2"
            >
              {loading ? 'Submitting...' : 'Record Audit Decision'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
