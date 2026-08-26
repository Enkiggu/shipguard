'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { fetchApi } from '../../lib/api';
import { Repository } from '../../lib/types';
import { RiskGradeBadge } from '../../components/RiskGradeBadge';
import { formatRelativeTime } from '../../lib/utils';
import {
  GitBranch,
  Search,
  Plus,
  Play,
  Lock,
  Globe,
  Filter,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  ExternalLink,
} from 'lucide-react';

export default function RepositoriesPage() {
  const [repos, setRepos] = useState<Repository[]>([]);
  const [searchTerm, setSearchTerm] = useState('');
  const [selectedGrade, setSelectedGrade] = useState<string>('ALL');
  const [selectedLang, setSelectedLang] = useState<string>('ALL');
  const [loading, setLoading] = useState(true);
  const [triggeringId, setTriggeringId] = useState<string | null>(null);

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

  const handleTriggerScan = async (repoId: string, e: React.MouseEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setTriggeringId(repoId);
    try {
      await fetchApi(`/api/repositories/${repoId}/scans`, { method: 'POST' });
      // Refresh list
      const data = await fetchApi<Repository[]>('/api/repositories');
      setRepos(data);
    } finally {
      setTriggeringId(null);
    }
  };

  const filtered = repos.filter((r) => {
    const matchSearch =
      r.fullName.toLowerCase().includes(searchTerm.toLowerCase()) ||
      r.name.toLowerCase().includes(searchTerm.toLowerCase());
    const matchGrade = selectedGrade === 'ALL' || r.riskGrade === selectedGrade;
    const matchLang = selectedLang === 'ALL' || r.language === selectedLang;
    return matchSearch && matchGrade && matchLang;
  });

  const languages = Array.from(new Set(repos.map((r) => r.language).filter(Boolean)));

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-extrabold text-white tracking-tight flex items-center gap-2">
            <GitBranch className="w-5 h-5 text-sky-400" />
            Monitored Repositories
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Continuous dependency graphs, vulnerability tracking, and security gate controls.
          </p>
        </div>

        <Link
          href="/integrations/github"
          className="inline-flex items-center gap-2 px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-bold transition-colors shadow-lg shadow-sky-600/20"
        >
          <Plus className="w-4 h-4" />
          Connect Repository
        </Link>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3 p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
        <div className="relative w-full sm:w-80">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search repositories by name or path..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="flex items-center gap-2 w-full sm:w-auto">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Filter className="w-3.5 h-3.5" />
            <span>Grade:</span>
            <select
              value={selectedGrade}
              onChange={(e) => setSelectedGrade(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none"
            >
              <option value="ALL">All Grades</option>
              <option value="A">Grade A</option>
              <option value="B">Grade B</option>
              <option value="C">Grade C</option>
              <option value="D">Grade D</option>
              <option value="F">Grade F</option>
            </select>
          </div>

          <div className="flex items-center gap-1.5 text-xs text-slate-400 ml-2">
            <span>Language:</span>
            <select
              value={selectedLang}
              onChange={(e) => setSelectedLang(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none"
            >
              <option value="ALL">All Languages</option>
              {languages.map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Repositories Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
        {loading ? (
          <div className="py-16 text-center text-xs text-sky-400 font-mono flex items-center justify-center gap-2">
            <RefreshCw className="w-4 h-4 animate-spin" />
            Loading repository inventory...
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-16 text-center text-xs text-slate-500">
            No repositories match your current filter parameters.
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="py-3.5 pl-4">Repository</th>
                <th className="py-3.5">Language</th>
                <th className="py-3.5">Visibility</th>
                <th className="py-3.5">Risk Score</th>
                <th className="py-3.5">Last Commit</th>
                <th className="py-3.5">Last Scan</th>
                <th className="py-3.5 text-right pr-4">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 font-mono">
              {filtered.map((repo) => (
                <tr key={repo.id} className="hover:bg-slate-800/30 transition-colors group">
                  <td className="py-3.5 pl-4">
                    <Link
                      href={`/repositories/${repo.id}`}
                      className="font-bold text-slate-200 hover:text-sky-400 transition-colors flex items-center gap-2"
                    >
                      <span>{repo.fullName}</span>
                      <ExternalLink className="w-3 h-3 opacity-0 group-hover:opacity-100 text-sky-400 transition-opacity" />
                    </Link>
                  </td>
                  <td className="py-3.5">
                    <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-sans font-medium text-[11px]">
                      {repo.language || 'Multi-Lang'}
                    </span>
                  </td>
                  <td className="py-3.5">
                    <span className="flex items-center gap-1 text-slate-400 font-sans text-xs">
                      {repo.visibility === 'private' ? (
                        <Lock className="w-3.5 h-3.5 text-slate-500" />
                      ) : (
                        <Globe className="w-3.5 h-3.5 text-slate-500" />
                      )}
                      <span className="capitalize">{repo.visibility}</span>
                    </span>
                  </td>
                  <td className="py-3.5">
                    <RiskGradeBadge grade={repo.riskGrade} score={repo.riskScore} size="sm" />
                  </td>
                  <td className="py-3.5 text-slate-400">
                    <span className="text-sky-400">{repo.lastCommitSha ? repo.lastCommitSha.slice(0, 7) : 'head'}</span>
                    <span className="text-slate-600 ml-1">({repo.defaultBranch})</span>
                  </td>
                  <td className="py-3.5 font-sans text-slate-400">
                    {formatRelativeTime(repo.lastScanAt)}
                  </td>
                  <td className="py-3.5 text-right pr-4 space-x-2">
                    <button
                      onClick={(e) => handleTriggerScan(repo.id, e)}
                      disabled={triggeringId === repo.id}
                      className="inline-flex items-center gap-1.5 px-3 py-1 bg-sky-600/20 hover:bg-sky-600/30 text-sky-400 border border-sky-500/30 rounded font-sans text-xs font-semibold transition-colors disabled:opacity-50"
                    >
                      {triggeringId === repo.id ? (
                        <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                      ) : (
                        <Play className="w-3.5 h-3.5 fill-current" />
                      )}
                      <span>Scan</span>
                    </button>
                    <Link
                      href={`/repositories/${repo.id}`}
                      className="inline-flex items-center px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded font-sans text-xs font-semibold transition-colors"
                    >
                      Details
                    </Link>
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
