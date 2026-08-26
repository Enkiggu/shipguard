'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { fetchApi } from '../../lib/api';
import { DashboardStats, Repository } from '../../lib/types';
import { MetricCard } from '../../components/MetricCard';
import { RiskGradeBadge } from '../../components/RiskGradeBadge';
import { PolicyStatusBadge } from '../../components/PolicyStatusBadge';
import { formatRelativeTime } from '../../lib/utils';
import {
  GitBranch,
  ShieldAlert,
  Key,
  ShieldCheck,
  AlertTriangle,
  ArrowUpRight,
  RefreshCw,
  FileSpreadsheet,
  Activity,
  Layers,
} from 'lucide-react';

export default function DashboardPage() {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [repos, setRepos] = useState<Repository[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function loadData() {
      try {
        const [statsData, reposData] = await Promise.all([
          fetchApi<DashboardStats>('/api/dashboard/stats'),
          fetchApi<Repository[]>('/api/repositories'),
        ]);
        setStats(statsData);
        setRepos(reposData);
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  if (loading || !stats) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="flex items-center gap-3 text-sky-400 font-mono text-sm">
          <RefreshCw className="w-5 h-5 animate-spin" />
          <span>Synchronizing ShipGuard Security Telemetry...</span>
        </div>
      </div>
    );
  }

  const highRiskRepos = repos.filter((r) => r.riskGrade === 'F' || r.riskGrade === 'D');

  return (
    <div className="space-y-8">
      {/* Top Banner / Posture Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 p-6 bg-gradient-to-r from-slate-900 via-slate-900/90 to-slate-950 border border-slate-800 rounded-2xl shadow-xl relative overflow-hidden">
        <div className="space-y-1">
          <div className="flex items-center gap-2.5">
            <h1 className="text-xl font-extrabold text-white tracking-tight">Security Posture Dashboard</h1>
            <span className="px-2.5 py-0.5 rounded-full text-[11px] font-bold bg-sky-500/10 text-sky-400 border border-sky-500/30">
              Live Monitoring
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-2xl">
            Continuous software supply-chain risk intelligence across repositories, automated SBOMs, CVE detection,
            and CI/CD security gating.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <div className="flex items-center gap-3 px-4 py-2 bg-slate-950/80 border border-slate-800 rounded-xl">
            <span className="text-xs text-slate-400 font-medium">Org Health:</span>
            <RiskGradeBadge grade={stats.healthGrade || 'C'} size="sm" />
          </div>

          <Link
            href="/reports"
            className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-xl text-xs font-semibold border border-slate-700 transition-colors"
          >
            <FileSpreadsheet className="w-4 h-4 text-sky-400" />
            Audit Report
          </Link>
        </div>
      </div>

      {/* Metrics Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <MetricCard
          title="Monitored Repositories"
          value={stats.totalRepositories}
          subtitle="All active GitHub repositories"
          icon={<GitBranch className="w-5 h-5" />}
          color="primary"
        />

        <MetricCard
          title="Critical Vulnerabilities"
          value={stats.criticalVulns}
          subtitle="Unresolved CVEs with CVSS >= 9.0"
          icon={<ShieldAlert className="w-5 h-5" />}
          color="red"
          trend={stats.criticalVulns > 0 ? 'Action Required' : 'Clean'}
          trendDirection={stats.criticalVulns > 0 ? 'up' : 'down'}
        />

        <MetricCard
          title="High Severity Findings"
          value={stats.highVulns}
          subtitle="High risk packages needing upgrades"
          icon={<AlertTriangle className="w-5 h-5" />}
          color="orange"
        />

        <MetricCard
          title="Exposed Secret Findings"
          value={stats.exposedSecrets}
          subtitle="Redacted credentials in code"
          icon={<Key className="w-5 h-5" />}
          color="amber"
        />
      </div>

      {/* Grid: Risk Distribution & Urgent Repos */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Risk Distribution Card */}
        <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-2">
              <Layers className="w-4 h-4 text-sky-400" /> Repository Risk Distribution
            </span>
          </div>

          <div className="space-y-3 pt-2">
            {[
              { grade: 'A', label: 'Minimal Risk (0-19)', color: 'bg-emerald-500', count: stats.riskDistribution.A || 0 },
              { grade: 'B', label: 'Low Risk (20-39)', color: 'bg-blue-500', count: stats.riskDistribution.B || 0 },
              { grade: 'C', label: 'Moderate Risk (40-59)', color: 'bg-amber-500', count: stats.riskDistribution.C || 0 },
              { grade: 'D', label: 'Elevated Risk (60-79)', color: 'bg-orange-500', count: stats.riskDistribution.D || 0 },
              { grade: 'F', label: 'Severe Risk (80-100)', color: 'bg-red-500', count: stats.riskDistribution.F || 0 },
            ].map((item) => {
              const total = stats.totalRepositories || 1;
              const pct = Math.round((item.count / total) * 100);

              return (
                <div key={item.grade} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono">
                    <span className="text-slate-300 font-semibold flex items-center gap-2">
                      <span className="w-4 text-center font-bold">{item.grade}</span>
                      <span className="text-slate-500 font-sans font-normal text-[11px]">{item.label}</span>
                    </span>
                    <span className="text-slate-400">
                      {item.count} <span className="text-slate-600">({pct}%)</span>
                    </span>
                  </div>
                  <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
                    <div className={`h-full ${item.color} rounded-full`} style={{ width: `${Math.max(pct, item.count > 0 ? 5 : 0)}%` }} />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Repositories Needing Attention */}
        <div className="lg:col-span-2 p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-bold text-slate-400 uppercase tracking-wider flex items-center gap-2">
              <Activity className="w-4 h-4 text-red-400" /> Repositories Requiring Remediation
            </span>
            <Link href="/repositories" className="text-xs text-sky-400 hover:text-sky-300 font-semibold flex items-center gap-1">
              View All ({repos.length}) <ArrowUpRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          <div className="divide-y divide-slate-800">
            {highRiskRepos.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">
                All monitored repositories meet organizational security baselines.
              </div>
            ) : (
              highRiskRepos.map((repo) => (
                <div key={repo.id} className="py-3 flex items-center justify-between hover:bg-slate-800/30 px-2 rounded-lg transition-colors">
                  <div className="flex items-center gap-3">
                    <RiskGradeBadge grade={repo.riskGrade} size="sm" />
                    <div>
                      <Link href={`/repositories/${repo.id}`} className="text-xs font-bold text-slate-200 hover:text-sky-400 font-mono">
                        {repo.fullName}
                      </Link>
                      <div className="text-[11px] text-slate-500 flex items-center gap-2 mt-0.5">
                        <span>{repo.language || 'Multi-Language'}</span>
                        <span>•</span>
                        <span>Scanned {formatRelativeTime(repo.lastScanAt)}</span>
                      </div>
                    </div>
                  </div>

                  <Link
                    href={`/repositories/${repo.id}`}
                    className="px-3 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-semibold border border-slate-700"
                  >
                    View Findings
                  </Link>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Recent Scan History Table */}
      <div className="bg-slate-900/60 border border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-bold text-slate-200 tracking-tight flex items-center gap-2">
            <RefreshCw className="w-4 h-4 text-sky-400" /> Recent Supply Chain Scan Executions
          </h2>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="pb-3 pl-2">Repository</th>
                <th className="pb-3">Commit / Branch</th>
                <th className="pb-3">Trigger</th>
                <th className="pb-3">Status</th>
                <th className="pb-3">Policy Gate</th>
                <th className="pb-3">Risk Grade</th>
                <th className="pb-3">Completed</th>
                <th className="pb-3 text-right pr-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {stats.recentScans.map((scan) => {
                const repo = repos.find((r) => r.id === scan.repositoryId);
                return (
                  <tr key={scan.id} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3 pl-2 font-bold text-slate-200">
                      {repo ? repo.name : 'payments-api'}
                    </td>
                    <td className="py-3 text-slate-400">
                      <span className="text-sky-400">{scan.commitSha.slice(0, 7)}</span>
                      <span className="text-slate-600 ml-1.5">({scan.branch})</span>
                    </td>
                    <td className="py-3">
                      <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300 font-sans font-medium">
                        {scan.trigger}
                      </span>
                    </td>
                    <td className="py-3">
                      <span className="text-xs text-emerald-400 font-bold font-sans flex items-center gap-1.5">
                        <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                        {scan.status}
                      </span>
                    </td>
                    <td className="py-3">
                      <PolicyStatusBadge status={scan.policyStatus} />
                    </td>
                    <td className="py-3">
                      <RiskGradeBadge grade={scan.riskGrade} score={scan.riskScore} size="sm" />
                    </td>
                    <td className="py-3 text-slate-400 font-sans text-xs">
                      {formatRelativeTime(scan.completedAt || scan.queuedAt)}
                    </td>
                    <td className="py-3 text-right pr-2">
                      <Link
                        href={`/repositories/${scan.repositoryId}`}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-sans font-semibold"
                      >
                        Inspect
                      </Link>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
