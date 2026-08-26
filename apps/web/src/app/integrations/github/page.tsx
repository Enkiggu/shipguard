'use client';

import React from 'react';
import { Github, CheckCircle2, ShieldCheck, Key, RefreshCw, ExternalLink } from 'lucide-react';

export default function GitHubIntegrationPage() {
  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-xl font-extrabold text-white tracking-tight flex items-center gap-2">
          <Github className="w-5 h-5 text-sky-400" />
          GitHub App & CI/CD Integration
        </h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Connect organizations, configure webhooks, and automate PR security checks.
        </p>
      </div>

      {/* GitHub App Status Card */}
      <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-center">
              <Github className="w-6 h-6 text-white" />
            </div>
            <div>
              <h3 className="text-sm font-bold text-slate-100">ShipGuard Security GitHub App</h3>
              <p className="text-xs text-slate-400">Installation ID: 123456 • Connected to Acme Org</p>
            </div>
          </div>

          <span className="flex items-center gap-1.5 px-3 py-1 bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 rounded-lg text-xs font-bold">
            <CheckCircle2 className="w-4 h-4" /> Connected & Active
          </span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2 text-xs font-mono">
          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-slate-500 block font-sans text-[11px]">Authentication</span>
            <span className="text-slate-200 font-bold">RSA App Tokens</span>
          </div>
          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-slate-500 block font-sans text-[11px]">Webhook Verification</span>
            <span className="text-emerald-400 font-bold">HMAC-SHA256</span>
          </div>
          <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
            <span className="text-slate-500 block font-sans text-[11px]">CI Security Gate</span>
            <span className="text-sky-400 font-bold">GitHub Checks API</span>
          </div>
        </div>
      </div>

      {/* GitHub Action Setup Guide */}
      <div className="p-6 bg-slate-900/60 border border-slate-800 rounded-xl space-y-4">
        <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-sky-400" /> GitHub Actions Workflow Integration
        </h3>
        <p className="text-xs text-slate-400">
          Add the following workflow file to <code className="text-sky-400">.github/workflows/shipguard.yml</code> to enforce CI security gates on pull requests:
        </p>

        <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs text-slate-300 overflow-x-auto">
          <pre>{`name: ShipGuard Security Gate

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]

jobs:
  security:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: shipguard/shipguard-action@v1
        with:
          api-url: \${{ secrets.SHIPGUARD_API_URL }}
          token: \${{ secrets.SHIPGUARD_TOKEN }}
          fail-on-policy-violation: true`}</pre>
        </div>
      </div>
    </div>
  );
}
