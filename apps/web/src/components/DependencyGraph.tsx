'use client';

import React, { useState } from 'react';
import { Dependency } from '../lib/types';
import { Package, GitFork, ShieldCheck, ShieldAlert, ChevronRight, ChevronDown, Search } from 'lucide-react';

interface Props {
  dependencies: Dependency[];
}

export function DependencyGraph({ dependencies }: Props) {
  const [searchTerm, setSearchTerm] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const filtered = dependencies.filter(
    (d) =>
      d.name.toLowerCase().includes(searchTerm.toLowerCase()) ||
      d.ecosystem.toLowerCase().includes(searchTerm.toLowerCase()) ||
      d.packageUrl.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const directDeps = filtered.filter((d) => d.scope === 'DIRECT');
  const transitiveDeps = filtered.filter((d) => d.scope === 'TRANSITIVE');

  const toggleExpand = (id: string) => {
    setExpanded((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  return (
    <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Package className="w-5 h-5 text-sky-400" />
          <h3 className="text-sm font-bold text-slate-100">Dependency Supply Chain Hierarchy</h3>
          <span className="text-xs px-2 py-0.5 rounded-full bg-slate-800 text-slate-300 font-mono">
            {dependencies.length} total
          </span>
        </div>

        <div className="relative w-full sm:w-64">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Filter components..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500"
          />
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Direct Dependencies */}
        <div className="p-4 bg-slate-950/70 border border-slate-800/80 rounded-lg space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <span className="text-xs font-bold text-sky-400 uppercase tracking-wider flex items-center gap-1.5">
              <Package className="w-4 h-4" /> Direct Dependencies ({directDeps.length})
            </span>
          </div>

          <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
            {directDeps.length === 0 ? (
              <div className="text-xs text-slate-500 text-center py-6">No direct dependencies matched.</div>
            ) : (
              directDeps.map((dep) => (
                <div
                  key={dep.id}
                  className="p-2.5 rounded-lg bg-slate-900 border border-slate-800/80 hover:border-slate-700 transition-all flex items-center justify-between"
                >
                  <div className="flex flex-col">
                    <span className="text-xs font-semibold text-slate-200 font-mono">{dep.name}</span>
                    <span className="text-[11px] text-slate-400 font-mono mt-0.5">v{dep.version}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-slate-400 font-mono uppercase">
                      {dep.ecosystem}
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 font-mono">
                      {dep.licenses?.[0] || 'MIT'}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Transitive Dependencies */}
        <div className="p-4 bg-slate-950/70 border border-slate-800/80 rounded-lg space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <span className="text-xs font-bold text-indigo-400 uppercase tracking-wider flex items-center gap-1.5">
              <GitFork className="w-4 h-4" /> Transitive Tree ({transitiveDeps.length})
            </span>
          </div>

          <div className="space-y-2 max-h-96 overflow-y-auto pr-1">
            {transitiveDeps.length === 0 ? (
              <div className="text-xs text-slate-500 text-center py-6">No transitive dependencies discovered.</div>
            ) : (
              transitiveDeps.map((dep) => (
                <div
                  key={dep.id}
                  className="p-2.5 rounded-lg bg-slate-900/50 border border-slate-800/60 hover:border-slate-700 transition-all flex items-center justify-between"
                >
                  <div className="flex flex-col">
                    <span className="text-xs font-semibold text-slate-300 font-mono">{dep.name}</span>
                    <span className="text-[11px] text-slate-500 font-mono mt-0.5">v{dep.version}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800/80 text-slate-400 font-mono uppercase">
                      {dep.ecosystem}
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800/60 text-slate-400 font-mono">
                      {dep.licenses?.[0] || 'Apache-2.0'}
                    </span>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
