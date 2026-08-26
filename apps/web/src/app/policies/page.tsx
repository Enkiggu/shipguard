'use client';

import React, { useEffect, useState } from 'react';
import { fetchApi } from '../../lib/api';
import { Policy } from '../../lib/types';
import { Sliders, ShieldCheck, Check, AlertTriangle, Save, RefreshCw } from 'lucide-react';

export default function PoliciesPage() {
  const [policy, setPolicy] = useState<Policy | null>(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [savedSuccess, setSavedSuccess] = useState(false);

  useEffect(() => {
    async function load() {
      try {
        const list = await fetchApi<Policy[]>('/api/policies');
        if (list && list.length > 0) {
          setPolicy(list[0]);
        } else {
          // Default fallback policy state
          setPolicy({
            id: 'p1',
            organizationId: 'org1',
            name: 'ShipGuard Default Security Policy',
            description: 'Organization standard CI/CD supply-chain security gate policy',
            isDefault: true,
            failOnCritical: true,
            maxHighAllowed: 0,
            failOnSecrets: true,
            failOnForbiddenLicenses: true,
            maxRiskScore: 70,
            warnOnUnknownLicense: true,
            failOnlyOnNewFindings: true,
            allowedLicenses: ['MIT', 'Apache-2.0', 'BSD-2-Clause', 'BSD-3-Clause', 'ISC', 'Unlicense'],
            forbiddenLicenses: ['GPL-3.0-only', 'GPL-3.0-or-later', 'AGPL-3.0-only', 'AGPL-3.0-or-later'],
          });
        }
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!policy) return;

    setSaving(true);
    try {
      await fetchApi(`/api/policies/${policy.id}`, {
        method: 'PUT',
        body: JSON.stringify(policy),
      });
      setSavedSuccess(true);
      setTimeout(() => setSavedSuccess(false), 3000);
    } finally {
      setSaving(false);
    }
  };

  if (loading || !policy) {
    return (
      <div className="flex items-center justify-center h-96 font-mono text-sm text-sky-400 gap-2">
        <RefreshCw className="w-5 h-5 animate-spin" /> Loading security policies...
      </div>
    );
  }

  return (
    <div className="space-y-6 max-w-4xl">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-extrabold text-white tracking-tight flex items-center gap-2">
            <Sliders className="w-5 h-5 text-sky-400" />
            Security & CI/CD Gate Policies
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Configure automated merge gating rules, threshold constraints, and license compliance rules.
          </p>
        </div>

        {savedSuccess && (
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 text-xs font-semibold animate-in fade-in">
            <Check className="w-4 h-4" /> Policy rules updated
          </div>
        )}
      </div>

      <form onSubmit={handleSave} className="space-y-6">
        {/* General Policy Info */}
        <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-sky-400" /> Policy Configuration
          </h3>

          <div className="space-y-3">
            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Policy Name
              </label>
              <input
                type="text"
                value={policy.name}
                onChange={(e) => setPolicy({ ...policy, name: e.target.value })}
                className="w-full p-2.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-medium"
              />
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-400 uppercase tracking-wider mb-1">
                Description
              </label>
              <input
                type="text"
                value={policy.description}
                onChange={(e) => setPolicy({ ...policy, description: e.target.value })}
                className="w-full p-2.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 focus:outline-none focus:border-sky-500 font-medium"
              />
            </div>
          </div>
        </div>

        {/* Gating Rule Toggles */}
        <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
          <h3 className="text-sm font-bold text-slate-100">CI/CD Gate Conditions (PASS / FAIL)</h3>

          <div className="space-y-3 divide-y divide-slate-800/80 text-xs">
            <div className="pt-3 flex items-center justify-between">
              <div>
                <span className="font-semibold text-slate-200 block">Fail on Critical Vulnerabilities</span>
                <span className="text-slate-500">Block build/merge if any unsuppressed Critical CVE exists</span>
              </div>
              <input
                type="checkbox"
                checked={policy.failOnCritical}
                onChange={(e) => setPolicy({ ...policy, failOnCritical: e.target.checked })}
                className="w-4 h-4 accent-sky-600 rounded"
              />
            </div>

            <div className="pt-3 flex items-center justify-between">
              <div>
                <span className="font-semibold text-slate-200 block">Fail on Exposed Secrets</span>
                <span className="text-slate-500">Block merge if API keys, tokens or private keys are discovered</span>
              </div>
              <input
                type="checkbox"
                checked={policy.failOnSecrets}
                onChange={(e) => setPolicy({ ...policy, failOnSecrets: e.target.checked })}
                className="w-4 h-4 accent-sky-600 rounded"
              />
            </div>

            <div className="pt-3 flex items-center justify-between">
              <div>
                <span className="font-semibold text-slate-200 block">Fail on Forbidden Licenses</span>
                <span className="text-slate-500">Block merge if packages with strong viral copyleft licenses (GPL/AGPL) are imported</span>
              </div>
              <input
                type="checkbox"
                checked={policy.failOnForbiddenLicenses}
                onChange={(e) => setPolicy({ ...policy, failOnForbiddenLicenses: e.target.checked })}
                className="w-4 h-4 accent-sky-600 rounded"
              />
            </div>

            <div className="pt-3 flex items-center justify-between">
              <div>
                <span className="font-semibold text-slate-200 block">Fail Only on New PR Findings</span>
                <span className="text-slate-500">Do not fail PRs for preexisting baseline findings on main branch</span>
              </div>
              <input
                type="checkbox"
                checked={policy.failOnlyOnNewFindings}
                onChange={(e) => setPolicy({ ...policy, failOnlyOnNewFindings: e.target.checked })}
                className="w-4 h-4 accent-sky-600 rounded"
              />
            </div>

            <div className="pt-3 flex items-center justify-between">
              <div>
                <span className="font-semibold text-slate-200 block">Maximum High Severity Allowed</span>
                <span className="text-slate-500">Threshold of allowed High findings before failing gate</span>
              </div>
              <input
                type="number"
                min={0}
                max={100}
                value={policy.maxHighAllowed}
                onChange={(e) => setPolicy({ ...policy, maxHighAllowed: parseInt(e.target.value, 10) || 0 })}
                className="w-20 p-1.5 bg-slate-950 border border-slate-800 rounded text-center text-xs font-mono text-slate-200"
              />
            </div>

            <div className="pt-3 flex items-center justify-between">
              <div>
                <span className="font-semibold text-slate-200 block">Maximum Risk Score Threshold</span>
                <span className="text-slate-500">Fail policy if calculated repository risk score exceeds this limit</span>
              </div>
              <div className="flex items-center gap-2">
                <input
                  type="number"
                  min={0}
                  max={100}
                  value={policy.maxRiskScore}
                  onChange={(e) => setPolicy({ ...policy, maxRiskScore: parseInt(e.target.value, 10) || 0 })}
                  className="w-20 p-1.5 bg-slate-950 border border-slate-800 rounded text-center text-xs font-mono text-slate-200"
                />
                <span className="text-slate-500">/ 100</span>
              </div>
            </div>
          </div>
        </div>

        {/* License Lists */}
        <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
          <h3 className="text-sm font-bold text-slate-100">License Lists (SPDX)</h3>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <label className="block font-semibold text-emerald-400 uppercase tracking-wider mb-1">
                Allowed Licenses
              </label>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex flex-wrap gap-1.5">
                {policy.allowedLicenses.map((lic) => (
                  <span key={lic} className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-400 font-mono text-[11px]">
                    {lic}
                  </span>
                ))}
              </div>
            </div>

            <div>
              <label className="block font-semibold text-red-400 uppercase tracking-wider mb-1">
                Forbidden Copyleft Licenses
              </label>
              <div className="p-3 bg-slate-950 border border-slate-800 rounded-lg flex flex-wrap gap-1.5">
                {policy.forbiddenLicenses.map((lic) => (
                  <span key={lic} className="px-2 py-0.5 rounded bg-red-500/10 text-red-400 font-mono text-[11px]">
                    {lic}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={saving}
            className="flex items-center gap-2 px-6 py-2.5 bg-sky-600 hover:bg-sky-500 text-white rounded-xl text-xs font-bold transition-colors shadow-lg shadow-sky-600/20 disabled:opacity-50"
          >
            {saving ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
            Save Policy Changes
          </button>
        </div>
      </form>
    </div>
  );
}
