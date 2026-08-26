'use client';

import React, { useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import { fetchApi } from '../../../lib/api';
import {
  Repository,
  Scan,
  VulnerabilityFinding,
  SecretFinding,
  LicenseFinding,
  Dependency,
} from '../../../lib/types';
import { RiskGradeBadge } from '../../../components/RiskGradeBadge';
import { SeverityBadge } from '../../../components/SeverityBadge';
import { PolicyStatusBadge } from '../../../components/PolicyStatusBadge';
import { ScanProgressBar } from '../../../components/ScanProgressBar';
import { DependencyGraph } from '../../../components/DependencyGraph';
import { SuppressModal } from '../../../components/SuppressModal';
import { formatRelativeTime } from '../../../lib/utils';
import {
  GitBranch,
  ShieldAlert,
  Key,
  Layers,
  FileCode,
  FileSpreadsheet,
  History,
  Play,
  Download,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  ExternalLink,
  Code2,
  Lock,
  ArrowDownToLine,
  FileCheck,
} from 'lucide-react';

export default function RepositoryDetailPage() {
  const params = useParams();
  const repoId = params.id as string;

  const [repo, setRepo] = useState<Repository | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [activeScan, setActiveScan] = useState<Scan | null>(null);
  const [vulns, setVulns] = useState<VulnerabilityFinding[]>([]);
  const [secrets, setSecrets] = useState<SecretFinding[]>([]);
  const [licenses, setLicenses] = useState<LicenseFinding[]>([]);
  const [deps, setDeps] = useState<Dependency[]>([]);
  const [activeTab, setActiveTab] = useState<'overview' | 'findings' | 'dependencies' | 'sbom' | 'secrets' | 'licenses' | 'scans' | 'reports'>('overview');
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);

  // Suppress Modal State
  const [suppressTarget, setSuppressTarget] = useState<{ id: string; title: string; type: 'VULNERABILITY' | 'SECRET' } | null>(null);

  const loadData = async () => {
    try {
      const [repoData, scansData] = await Promise.all([
        fetchApi<Repository>(`/api/repositories/${repoId}`),
        fetchApi<Scan[]>(`/api/repositories/${repoId}/scans`),
      ]);

      setRepo(repoData);
      setScans(scansData || []);

      if (scansData && scansData.length > 0) {
        const latestScan = scansData[0];
        setActiveScan(latestScan);
        const detail = await fetchApi<{
          vulnerabilities: VulnerabilityFinding[];
          secrets: SecretFinding[];
          licenses: LicenseFinding[];
          dependencies: Dependency[];
        }>(`/api/scans/${latestScan.id}`);

        setVulns(detail.vulnerabilities || []);
        setSecrets(detail.secrets || []);
        setLicenses(detail.licenses || []);
        setDeps(detail.dependencies || []);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [repoId]);

  const handleTriggerScan = async () => {
    setScanning(true);
    try {
      await fetchApi(`/api/repositories/${repoId}/scans`, { method: 'POST' });
      await loadData();
    } finally {
      setScanning(false);
    }
  };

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

  if (loading || !repo) {
    return (
      <div className="flex items-center justify-center h-96 font-mono text-sm text-sky-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin" />
        Loading repository security posture...
      </div>
    );
  }

  const critVulns = vulns.filter((v) => v.severity === 'CRITICAL');
  const highVulns = vulns.filter((v) => v.severity === 'HIGH');
  const openSecrets = secrets.filter((s) => s.status === 'OPEN');
  const forbiddenLics = licenses.filter((l) => l.category === 'FORBIDDEN');

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="p-6 bg-slate-900/80 border border-slate-800 rounded-2xl flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex items-center gap-3">
            <h1 className="text-xl font-extrabold text-white tracking-tight font-mono">{repo.fullName}</h1>
            <span className="text-xs px-2.5 py-0.5 rounded bg-slate-800 text-slate-300 font-medium">
              {repo.language || 'TypeScript'}
            </span>
            <span className="text-xs text-slate-500 font-mono">({repo.defaultBranch})</span>
          </div>
          <p className="text-xs text-slate-400">
            Last analyzed commit <code className="text-sky-400">{repo.lastCommitSha?.slice(0, 7) || 'head'}</code> •{' '}
            {formatRelativeTime(repo.lastScanAt)}
          </p>
        </div>

        <div className="flex items-center gap-3">
          <RiskGradeBadge grade={repo.riskGrade} score={repo.riskScore} size="md" />
          <button
            onClick={handleTriggerScan}
            disabled={scanning}
            className="flex items-center gap-2 px-4 py-2 bg-sky-600 hover:bg-sky-500 text-white rounded-xl text-xs font-bold transition-colors disabled:opacity-50 shadow-lg shadow-sky-600/20"
          >
            {scanning ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-current" />}
            <span>Run Security Scan</span>
          </button>
        </div>
      </div>

      {/* Tabs Navigation */}
      <div className="flex border-b border-slate-800 gap-2 overflow-x-auto text-xs font-semibold">
        {[
          { id: 'overview', label: 'Overview', icon: Layers, count: null },
          { id: 'findings', label: 'Vulnerabilities', icon: ShieldAlert, count: vulns.length },
          { id: 'dependencies', label: 'Dependencies & Tree', icon: GitBranch, count: deps.length },
          { id: 'sbom', label: 'SBOM Artifacts', icon: FileCode, count: null },
          { id: 'secrets', label: 'Secrets', icon: Key, count: secrets.length },
          { id: 'licenses', label: 'License Compliance', icon: FileCheck, count: forbiddenLics.length },
          { id: 'scans', label: 'Scan History', icon: History, count: scans.length },
          { id: 'reports', label: 'Compliance Reports', icon: FileSpreadsheet, count: null },
        ].map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id as any)}
              className={`flex items-center gap-2 px-4 py-3 border-b-2 transition-all shrink-0 ${
                isActive
                  ? 'border-sky-500 text-sky-400 bg-sky-500/5'
                  : 'border-transparent text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              <Icon className="w-4 h-4" />
              <span>{tab.label}</span>
              {tab.count !== null && (
                <span className={`px-1.5 py-0.2 rounded-full text-[10px] font-mono ${isActive ? 'bg-sky-500/20 text-sky-300' : 'bg-slate-800 text-slate-400'}`}>
                  {tab.count}
                </span>
              )}
            </button>
          );
        })}
      </div>

      {/* TAB 1: OVERVIEW */}
      {activeTab === 'overview' && (
        <div className="space-y-6">
          {/* Active Scan Banner */}
          {activeScan && activeScan.status !== 'COMPLETED' && (
            <ScanProgressBar
              status={activeScan.status}
              progress={activeScan.progress}
              currentStep={activeScan.currentStep}
            />
          )}

          {/* Key Posture Cards */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl space-y-1">
              <span className="text-xs text-slate-400 font-semibold uppercase">CI Policy Gate</span>
              <div className="pt-2">
                <PolicyStatusBadge status={activeScan?.policyStatus || 'PASS'} />
              </div>
            </div>

            <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl space-y-1">
              <span className="text-xs text-slate-400 font-semibold uppercase">Critical CVEs</span>
              <p className="text-2xl font-mono font-bold text-red-400 pt-1">{critVulns.length}</p>
            </div>

            <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl space-y-1">
              <span className="text-xs text-slate-400 font-semibold uppercase">Exposed Secrets</span>
              <p className="text-2xl font-mono font-bold text-amber-400 pt-1">{openSecrets.length}</p>
            </div>

            <div className="p-4 bg-slate-900/60 border border-slate-800 rounded-xl space-y-1">
              <span className="text-xs text-slate-400 font-semibold uppercase">Copyleft Violations</span>
              <p className="text-2xl font-mono font-bold text-orange-400 pt-1">{forbiddenLics.length}</p>
            </div>
          </div>

          {/* Explainable Risk Scoring Breakdown */}
          <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-sky-400" />
                <h3 className="text-sm font-bold text-slate-100">Transparent Risk Score Breakdown</h3>
              </div>
              <span className="font-mono text-xs text-slate-400">
                Score: <b className="text-slate-100">{repo.riskScore}</b> / 100
              </span>
            </div>

            <div className="space-y-2 divide-y divide-slate-800/80 text-xs">
              {critVulns.length > 0 && (
                <div className="pt-2 flex justify-between items-center text-slate-300">
                  <span>Critical Vulnerabilities ({critVulns.length} detected @ +20 ea)</span>
                  <span className="font-mono font-bold text-red-400">+{critVulns.length * 20}</span>
                </div>
              )}
              {highVulns.length > 0 && (
                <div className="pt-2 flex justify-between items-center text-slate-300">
                  <span>High Vulnerabilities ({highVulns.length} detected @ +8 ea)</span>
                  <span className="font-mono font-bold text-orange-400">+{highVulns.length * 8}</span>
                </div>
              )}
              {openSecrets.length > 0 && (
                <div className="pt-2 flex justify-between items-center text-slate-300">
                  <span>Exposed Hardcoded Secrets ({openSecrets.length} detected @ +25 ea)</span>
                  <span className="font-mono font-bold text-amber-400">+{openSecrets.length * 25}</span>
                </div>
              )}
              {forbiddenLics.length > 0 && (
                <div className="pt-2 flex justify-between items-center text-slate-300">
                  <span>Forbidden Copyleft Licenses ({forbiddenLics.length} detected @ +12 ea)</span>
                  <span className="font-mono font-bold text-orange-400">+{forbiddenLics.length * 12}</span>
                </div>
              )}
              {repo.riskScore === 0 && (
                <div className="pt-2 text-slate-500 italic">
                  No risk penalties applied. Repository meets clean baseline.
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: FINDINGS */}
      {activeTab === 'findings' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
          <div className="p-4 bg-slate-950/60 border-b border-slate-800 flex justify-between items-center">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Detected Vulnerabilities ({vulns.length})
            </span>
          </div>

          {vulns.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">
              No known vulnerable dependencies detected in this scan.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                  <th className="py-3 pl-4">Severity</th>
                  <th className="py-3">Vulnerability ID</th>
                  <th className="py-3">Package</th>
                  <th className="py-3">Installed</th>
                  <th className="py-3">Fix Guidance</th>
                  <th className="py-3">Status</th>
                  <th className="py-3 text-right pr-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {vulns.map((v) => (
                  <tr key={v.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 pl-4 font-sans">
                      <SeverityBadge severity={v.severity} />
                    </td>
                    <td className="py-3 font-bold text-slate-200">
                      <span>{v.vulnerabilityId}</span>
                      {v.cvssScore && (
                        <span className="ml-1.5 text-[10px] text-slate-400 font-sans">
                          (CVSS {v.cvssScore})
                        </span>
                      )}
                    </td>
                    <td className="py-3 text-sky-400">{v.packageName}</td>
                    <td className="py-3 text-slate-400">{v.installedVersion}</td>
                    <td className="py-3 text-emerald-400">
                      {v.fixedVersion ? `Upgrade >= ${v.fixedVersion}` : 'No fixed version yet'}
                    </td>
                    <td className="py-3 font-sans">
                      <span className={`px-2 py-0.5 rounded text-[11px] font-bold ${v.status === 'OPEN' ? 'bg-red-500/10 text-red-400' : 'bg-slate-800 text-slate-400'}`}>
                        {v.status}
                      </span>
                    </td>
                    <td className="py-3 text-right pr-4 font-sans">
                      <button
                        onClick={() => setSuppressTarget({ id: v.id, title: `${v.vulnerabilityId} in ${v.packageName}`, type: 'VULNERABILITY' })}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-semibold"
                      >
                        Triage / Suppress
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* TAB 3: DEPENDENCIES & GRAPH */}
      {activeTab === 'dependencies' && <DependencyGraph dependencies={deps} />}

      {/* TAB 4: SBOM */}
      {activeTab === 'sbom' && (
        <div className="space-y-4">
          <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl flex items-center justify-between">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <FileCode className="w-5 h-5 text-sky-400" /> Standardized Software Bill of Materials (SBOM)
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Download machine-readable SBOM documents formatted in CycloneDX 1.5 JSON or SPDX 2.3 JSON.
              </p>
            </div>

            <div className="flex gap-3">
              {activeScan && (
                <>
                  <a
                    href={`http://localhost:5050/api/scans/${activeScan.id}/sbom?format=cyclonedx`}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-2 px-3.5 py-2 bg-sky-600/20 hover:bg-sky-600/30 text-sky-400 border border-sky-500/30 rounded-lg text-xs font-bold"
                  >
                    <ArrowDownToLine className="w-4 h-4" /> Download CycloneDX JSON
                  </a>
                  <a
                    href={`http://localhost:5050/api/scans/${activeScan.id}/sbom?format=spdx`}
                    target="_blank"
                    rel="noreferrer"
                    className="flex items-center gap-2 px-3.5 py-2 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-bold border border-slate-700"
                  >
                    <ArrowDownToLine className="w-4 h-4" /> Download SPDX JSON
                  </a>
                </>
              )}
            </div>
          </div>

          <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs text-slate-300 max-h-96 overflow-y-auto">
            <pre>{JSON.stringify({
              bomFormat: "CycloneDX",
              specVersion: "1.5",
              componentCount: deps.length,
              sampleComponents: deps.slice(0, 5).map(d => ({ name: d.name, version: d.version, purl: d.packageUrl, scope: d.scope })),
            }, null, 2)}</pre>
          </div>
        </div>
      )}

      {/* TAB 5: SECRETS */}
      {activeTab === 'secrets' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
          <div className="p-4 bg-slate-950/60 border-b border-slate-800 flex justify-between items-center">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Exposed Secrets & API Keys ({secrets.length})
            </span>
          </div>

          {secrets.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">
              No exposed credentials or secrets detected in source code.
            </div>
          ) : (
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                  <th className="py-3 pl-4">Rule ID</th>
                  <th className="py-3">File Location</th>
                  <th className="py-3">Redacted Match</th>
                  <th className="py-3">Fingerprint</th>
                  <th className="py-3 text-right pr-4">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono">
                {secrets.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3 pl-4 font-bold text-amber-400">{s.ruleId}</td>
                    <td className="py-3 text-slate-300">
                      {s.file}:{s.startLine}
                    </td>
                    <td className="py-3 text-red-400 bg-red-950/20 px-2 rounded">
                      {s.redactedValue}
                    </td>
                    <td className="py-3 text-slate-500 text-[11px]">{s.fingerprint.slice(0, 16)}...</td>
                    <td className="py-3 text-right pr-4 font-sans">
                      <button
                        onClick={() => setSuppressTarget({ id: s.id, title: `Secret ${s.ruleId} at ${s.file}:${s.startLine}`, type: 'SECRET' })}
                        className="px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded text-xs font-semibold"
                      >
                        Triage / Suppress
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* TAB 6: LICENSES */}
      {activeTab === 'licenses' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
          <div className="p-4 bg-slate-950/60 border-b border-slate-800">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              SPDX Software License Compliance Analysis ({licenses.length})
            </span>
          </div>

          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="py-3 pl-4">Package</th>
                <th className="py-3">Version</th>
                <th className="py-3">SPDX Identifier</th>
                <th className="py-3">Category</th>
                <th className="py-3">Source File</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {licenses.map((l) => (
                <tr key={l.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 pl-4 font-bold text-slate-200">{l.packageName}</td>
                  <td className="py-3 text-slate-400">{l.packageVersion}</td>
                  <td className="py-3 text-sky-400 font-bold">{l.spdxId}</td>
                  <td className="py-3 font-sans">
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-bold ${
                        l.category === 'FORBIDDEN'
                          ? 'bg-red-500/10 text-red-400 border border-red-500/20'
                          : l.category === 'REVIEW_REQUIRED'
                          ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                          : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                      }`}
                    >
                      {l.category}
                    </span>
                  </td>
                  <td className="py-3 text-slate-500">{l.sourceFile}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 7: SCANS */}
      {activeTab === 'scans' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
          <div className="p-4 bg-slate-950/60 border-b border-slate-800">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Asynchronous Scan Execution History ({scans.length})
            </span>
          </div>

          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="py-3 pl-4">Scan ID</th>
                <th className="py-3">Commit SHA</th>
                <th className="py-3">Trigger</th>
                <th className="py-3">Status</th>
                <th className="py-3">Risk Grade</th>
                <th className="py-3">Duration</th>
                <th className="py-3">Executed At</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {scans.map((s) => (
                <tr key={s.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 pl-4 font-bold text-slate-300">{s.id.slice(0, 8)}...</td>
                  <td className="py-3 text-sky-400">{s.commitSha.slice(0, 7)}</td>
                  <td className="py-3 font-sans">{s.trigger}</td>
                  <td className="py-3 font-sans font-bold text-emerald-400">{s.status}</td>
                  <td className="py-3">
                    <RiskGradeBadge grade={s.riskGrade} score={s.riskScore} size="sm" />
                  </td>
                  <td className="py-3 text-slate-400">{s.durationMs ? `${(s.durationMs / 1000).toFixed(1)}s` : 'N/A'}</td>
                  <td className="py-3 font-sans text-slate-500">{formatRelativeTime(s.completedAt || s.queuedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 8: REPORTS */}
      {activeTab === 'reports' && (
        <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <FileSpreadsheet className="w-5 h-5 text-sky-400" /> Export Compliance & Audit Reports
            </h3>
          </div>

          <p className="text-xs text-slate-400">
            Export cryptographically signed security audit reports with SHA-256 integrity verification.
          </p>

          <div className="flex gap-4 pt-2">
            {activeScan && (
              <>
                <a
                  href={`http://localhost:5050/api/scans/${activeScan.id}/report?type=PDF`}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-2 px-4 py-2.5 bg-sky-600 hover:bg-sky-500 text-white rounded-lg text-xs font-bold shadow-lg shadow-sky-600/20 transition-colors"
                >
                  <Download className="w-4 h-4" /> Download PDF Security Audit Report
                </a>
                <a
                  href={`http://localhost:5050/api/scans/${activeScan.id}/report?type=JSON`}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center gap-2 px-4 py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs font-bold border border-slate-700 transition-colors"
                >
                  <Download className="w-4 h-4" /> Download Normalized JSON Report
                </a>
              </>
            )}
          </div>
        </div>
      )}

      {/* Suppress Modal */}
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
