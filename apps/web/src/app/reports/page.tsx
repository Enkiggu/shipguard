'use client';

import React, { useEffect, useState } from 'react';
import { fetchApi } from '../../lib/api';
import { Repository } from '../../lib/types';
import { formatRelativeTime } from '../../lib/utils';
import { FileSpreadsheet, Download, ShieldCheck, FileCheck, CheckCircle2, RefreshCw } from 'lucide-react';

export default function ReportsPage() {
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const data = await fetchApi<Repository[]>('/api/repositories');
        setRepos(data);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-xl font-extrabold text-white tracking-tight flex items-center gap-2">
          <FileSpreadsheet className="w-5 h-5 text-sky-400" />
          Security Audit & Compliance Reports
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Executive summary reports, vulnerability matrices, and non-repudiation SHA-256 artifacts.
        </p>
      </div>

      {/* Reports Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        <div className="p-4 bg-slate-950/60 border-b border-slate-800">
          <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
            Repository Security Reports
          </span>
        </div>

        {loading ? (
          <div className="py-16 text-center text-xs text-sky-400 font-mono flex items-center justify-center gap-2">
            <RefreshCw className="w-4 h-4 animate-spin" /> Loading reports...
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="py-3.5 pl-4">Repository</th>
                <th className="py-3.5">Risk Grade</th>
                <th className="py-3.5">Last Scanned Commit</th>
                <th className="py-3.5">Generated At</th>
                <th className="py-3.5 text-right pr-4">Downloads</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {repos.map((repo) => (
                <tr key={repo.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3.5 pl-4 font-bold text-slate-200">{repo.fullName}</td>
                  <td className="py-3.5">
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-sky-400 font-bold">
                      Grade {repo.riskGrade} ({repo.riskScore}/100)
                    </span>
                  </td>
                  <td className="py-3.5 text-slate-400">{repo.lastCommitSha?.slice(0, 7) || 'head'}</td>
                  <td className="py-3.5 font-sans text-slate-400">{formatRelativeTime(repo.lastScanAt)}</td>
                  <td className="py-3.5 text-right pr-4 space-x-2 font-sans">
                    <a
                      href={`http://localhost:5050/api/scans/11111111-1111-1111-1111-111111111111/report?type=PDF`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1 bg-sky-600/20 hover:bg-sky-600/30 text-sky-400 border border-sky-500/30 rounded text-xs font-semibold"
                    >
                      <Download className="w-3.5 h-3.5" /> PDF
                    </a>
                    <a
                      href={`http://localhost:5050/api/scans/11111111-1111-1111-1111-111111111111/report?type=JSON`}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1.5 px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-semibold"
                    >
                      <Download className="w-3.5 h-3.5" /> JSON
                    </a>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
