'use client';

import React, { useEffect, useState } from 'react';
import { fetchApi } from '../../lib/api';
import { VulnerabilityFinding, SecretFinding } from '../../lib/types';
import { SeverityBadge } from '../../components/SeverityBadge';
import { SuppressModal } from '../../components/SuppressModal';
import { ShieldAlert, Key, Filter, Search, RefreshCw, CheckCircle2 } from 'lucide-react';

export default function FindingsPage() {
  const [vulns, setVulns] = useState<VulnerabilityFinding[]>([]);
  const [secrets, setSecrets] = useState<SecretFinding[]>([]);
  const [filterType, setFilterType] = useState<'ALL' | 'VULNERABILITY' | 'SECRET'>('ALL');
  const [filterSeverity, setFilterSeverity] = useState<string>('ALL');
  const [searchTerm, setSearchTerm] = useState('');
  const [loading, setLoading] = useState(true);
  const [suppressTarget, setSuppressTarget] = useState<{ id: string; title: string; type: 'VULNERABILITY' | 'SECRET' } | null>(null);

  const loadData = async () => {
    try {
      const data = await fetchApi<{
        vulnerabilities: VulnerabilityFinding[];
        secrets: SecretFinding[];
      }>('/api/findings');
      setVulns(data.vulnerabilities || []);
      setSecrets(data.secrets || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSuppress = async (reason: string, status: 'SUPPRESSED' | 'FALSE_POSITIVE') => {
    if (!suppressTarget) return;
    await fetchApi(`/api/findings/${suppressTarget.id}/suppress`, {
      method: 'POST',
      body: JSON.stringify({
        reason,
        findingType: suppressTarget.type,
        status,
      }),
    });
    await loadData();
  };

  const filteredVulns = vulns.filter((v) => {
    const matchSearch =
      v.vulnerabilityId.toLowerCase().includes(searchTerm.toLowerCase()) ||
      v.packageName.toLowerCase().includes(searchTerm.toLowerCase()) ||
      v.summary.toLowerCase().includes(searchTerm.toLowerCase());
    const matchSev = filterSeverity === 'ALL' || v.severity === filterSeverity;
    return matchSearch && matchSev;
  });

  const filteredSecrets = secrets.filter((s) => {
    return (
      s.ruleId.toLowerCase().includes(searchTerm.toLowerCase()) ||
      s.file.toLowerCase().includes(searchTerm.toLowerCase()) ||
      s.redactedValue.toLowerCase().includes(searchTerm.toLowerCase())
    );
  });

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-extrabold text-white tracking-tight flex items-center gap-2">
            <ShieldAlert className="w-5 h-5 text-sky-400" />
            Global Security Findings & Triage
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Unified vulnerability intelligence, secret detections, and audit-backed risk suppression.
          </p>
        </div>
      </div>

      {/* Filter and Search Bar */}
      <div className="flex flex-col sm:flex-row items-center justify-between gap-3 p-4 bg-slate-900/60 border border-slate-800 rounded-xl">
        <div className="relative w-full sm:w-80">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search CVE, package name, secret rule..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full pl-9 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500"
          />
        </div>

        <div className="flex items-center gap-3 w-full sm:w-auto">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <span>Type:</span>
            <select
              value={filterType}
              onChange={(e) => setFilterType(e.target.value as any)}
              className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none"
            >
              <option value="ALL">All Findings</option>
              <option value="VULNERABILITY">Vulnerabilities Only</option>
              <option value="SECRET">Secrets Only</option>
            </select>
          </div>

          {filterType !== 'SECRET' && (
            <div className="flex items-center gap-1.5 text-xs text-slate-400">
              <span>Severity:</span>
              <select
                value={filterSeverity}
                onChange={(e) => setFilterSeverity(e.target.value)}
                className="bg-slate-950 border border-slate-800 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none"
              >
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
            </div>
          )}
        </div>
      </div>

      {/* Findings Table */}
      <div className="space-y-6">
        {/* Vulnerabilities Table */}
        {(filterType === 'ALL' || filterType === 'VULNERABILITY') && (
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
            <div className="p-4 bg-slate-950/60 border-b border-slate-800 flex justify-between items-center">
              <span className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-sky-400" /> Vulnerabilities ({filteredVulns.length})
              </span>
            </div>

            {loading ? (
              <div className="py-12 text-center text-xs text-sky-400 font-mono flex items-center justify-center gap-2">
                <RefreshCw className="w-4 h-4 animate-spin" /> Loading findings...
              </div>
            ) : filteredVulns.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">No vulnerabilities match filter.</div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                    <th className="py-3 pl-4">Severity</th>
                    <th className="py-3">Vulnerability ID</th>
                    <th className="py-3">Package</th>
                    <th className="py-3">Installed</th>
                    <th className="py-3">Summary</th>
                    <th className="py-3">Fix Guidance</th>
                    <th className="py-3 text-right pr-4">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {filteredVulns.map((v) => (
                    <tr key={v.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 pl-4 font-sans">
                        <SeverityBadge severity={v.severity} />
                      </td>
                      <td className="py-3 font-bold text-slate-200">{v.vulnerabilityId}</td>
                      <td className="py-3 text-sky-400">{v.packageName}</td>
                      <td className="py-3 text-slate-400">{v.installedVersion}</td>
                      <td className="py-3 text-slate-300 font-sans max-w-xs truncate">{v.summary}</td>
                      <td className="py-3 text-emerald-400 font-sans">
                        {v.fixedVersion ? `Upgrade >= ${v.fixedVersion}` : 'Pending fix'}
                      </td>
                      <td className="py-3 text-right pr-4 font-sans">
                        <button
                          onClick={() => setSuppressTarget({ id: v.id, title: `${v.vulnerabilityId} in ${v.packageName}`, type: 'VULNERABILITY' })}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-semibold"
                        >
                          Triage
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}

        {/* Secrets Table */}
        {(filterType === 'ALL' || filterType === 'SECRET') && (
          <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
            <div className="p-4 bg-slate-950/60 border-b border-slate-800 flex justify-between items-center">
              <span className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <Key className="w-4 h-4 text-amber-400" /> Exposed Secret Tokens ({filteredSecrets.length})
              </span>
            </div>

            {filteredSecrets.length === 0 ? (
              <div className="py-8 text-center text-xs text-slate-500">No exposed secrets detected.</div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                    <th className="py-3 pl-4">Rule</th>
                    <th className="py-3">Location</th>
                    <th className="py-3">Redacted Secret Value</th>
                    <th className="py-3">Fingerprint</th>
                    <th className="py-3 text-right pr-4">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono">
                  {filteredSecrets.map((s) => (
                    <tr key={s.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 pl-4 font-bold text-amber-400">{s.ruleId}</td>
                      <td className="py-3 text-slate-300">
                        {s.file}:{s.startLine}
                      </td>
                      <td className="py-3 text-red-400 bg-red-950/20 px-2 rounded">{s.redactedValue}</td>
                      <td className="py-3 text-slate-500">{s.fingerprint.slice(0, 16)}...</td>
                      <td className="py-3 text-right pr-4 font-sans">
                        <button
                          onClick={() => setSuppressTarget({ id: s.id, title: `Secret ${s.ruleId} at ${s.file}`, type: 'SECRET' })}
                          className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-semibold"
                        >
                          Triage
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        )}
      </div>

      {suppressTarget && (
        <SuppressModal
          isOpen={!!suppressTarget}
          onClose={() => setSuppressTarget(null)}
          onConfirm={handleSuppress}
          findingTitle={suppressTarget.title}
          findingType={suppressTarget.type}
        />
      )}
    </div>
  );
}
