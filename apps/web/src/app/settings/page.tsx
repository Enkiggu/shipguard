'use client';

import React, { useEffect, useState } from 'react';
import { fetchApi } from '../../lib/api';
import { AuditLog } from '../../lib/types';
import { formatRelativeTime } from '../../lib/utils';
import { Settings, Users, Shield, History, RefreshCw, Key } from 'lucide-react';

export default function SettingsPage() {
  const [activeTab, setActiveTab] = useState<'members' | 'audit'>('members');
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    async function load() {
      try {
        const logs = await fetchApi<AuditLog[]>('/api/settings/audit');
        setAuditLogs(logs || []);
      } finally {
        setLoading(false);
      }
    }
    load();
  }, []);

  const members = [
    { id: '1', name: 'Security Lead', email: 'secops@acme.com', role: 'OWNER', avatar: 'SL' },
    { id: '2', name: 'AppSec Engineer', email: 'appsec@acme.com', role: 'SECURITY_ENGINEER', avatar: 'AE' },
    { id: '3', name: 'DevSecOps Specialist', email: 'devops@acme.com', role: 'ADMIN', avatar: 'DS' },
    { id: '4', name: 'Senior Developer', email: 'dev@acme.com', role: 'DEVELOPER', avatar: 'SD' },
  ];

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h1 className="text-xl font-extrabold text-white tracking-tight flex items-center gap-2">
          <Settings className="w-5 h-5 text-sky-400" />
          Organization Settings & Access Control
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Role-based access control (RBAC), multi-tenant administration, and non-repudiation audit trails.
        </p>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-800 gap-2">
        <button
          onClick={() => setActiveTab('members')}
          className={`flex items-center gap-2 px-4 py-3 border-b-2 text-xs font-semibold transition-colors ${
            activeTab === 'members'
              ? 'border-sky-500 text-sky-400 bg-sky-500/5'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Users className="w-4 h-4" /> Team Members & RBAC
        </button>

        <button
          onClick={() => setActiveTab('audit')}
          className={`flex items-center gap-2 px-4 py-3 border-b-2 text-xs font-semibold transition-colors ${
            activeTab === 'audit'
              ? 'border-sky-500 text-sky-400 bg-sky-500/5'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <History className="w-4 h-4" /> Immutable Audit Log
        </button>
      </div>

      {/* TAB 1: MEMBERS */}
      {activeTab === 'members' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
          <div className="p-4 bg-slate-950/60 border-b border-slate-800 flex justify-between items-center">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider">
              Active Organization Members ({members.length})
            </span>
          </div>

          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="py-3.5 pl-4">Member</th>
                <th className="py-3.5">Email</th>
                <th className="py-3.5">Role</th>
                <th className="py-3.5 text-right pr-4">Access Tier</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {members.map((m) => (
                <tr key={m.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3.5 pl-4 flex items-center gap-3">
                    <div className="w-8 h-8 rounded-full bg-gradient-to-tr from-sky-600 to-indigo-600 flex items-center justify-center text-white text-xs font-bold">
                      {m.avatar}
                    </div>
                    <span className="font-bold text-slate-200">{m.name}</span>
                  </td>
                  <td className="py-3.5 text-slate-400 font-mono">{m.email}</td>
                  <td className="py-3.5">
                    <span
                      className={`px-2.5 py-0.5 rounded text-[11px] font-bold font-mono ${
                        m.role === 'OWNER'
                          ? 'bg-purple-500/10 text-purple-400 border border-purple-500/30'
                          : m.role === 'SECURITY_ENGINEER'
                          ? 'bg-sky-500/10 text-sky-400 border border-sky-500/30'
                          : m.role === 'ADMIN'
                          ? 'bg-amber-500/10 text-amber-400 border border-amber-500/30'
                          : 'bg-slate-800 text-slate-300'
                      }`}
                    >
                      {m.role}
                    </span>
                  </td>
                  <td className="py-3.5 text-right pr-4 text-slate-500 font-mono text-[11px]">
                    Full Tenant Management
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* TAB 2: AUDIT LOG */}
      {activeTab === 'audit' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden shadow-lg">
          <div className="p-4 bg-slate-950/60 border-b border-slate-800 flex justify-between items-center">
            <span className="text-xs font-bold text-slate-300 uppercase tracking-wider flex items-center gap-2">
              <Shield className="w-4 h-4 text-emerald-400" /> Immutable Audit Trail
            </span>
          </div>

          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-500 uppercase tracking-wider font-semibold">
                <th className="py-3.5 pl-4">Actor</th>
                <th className="py-3.5">Action</th>
                <th className="py-3.5">Resource</th>
                <th className="py-3.5">IP Address</th>
                <th className="py-3.5 text-right pr-4">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60 font-mono">
              {auditLogs.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-500 font-sans">
                    Audit log events are actively recorded upon security triggers and policy modifications.
                  </td>
                </tr>
              ) : (
                auditLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-800/30 transition-colors">
                    <td className="py-3.5 pl-4 text-slate-200">{log.actor}</td>
                    <td className="py-3.5 font-bold text-sky-400">{log.action}</td>
                    <td className="py-3.5 text-slate-400">
                      {log.resourceType}: {log.resourceId}
                    </td>
                    <td className="py-3.5 text-slate-500">{log.ipAddress || '127.0.0.1'}</td>
                    <td className="py-3.5 text-right pr-4 text-slate-400 font-sans">
                      {formatRelativeTime(log.createdAt)}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
