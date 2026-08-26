'use client';

import React from 'react';
import { Search, Bell, Building2, Shield, User as UserIcon } from 'lucide-react';

export function Navbar() {
  return (
    <header className="h-16 border-b border-slate-800 bg-slate-950/80 backdrop-blur-md px-6 flex items-center justify-between sticky top-0 z-30">
      {/* Organization Switcher & Search */}
      <div className="flex items-center gap-6">
        <div className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-200 text-xs font-semibold">
          <Building2 className="w-4 h-4 text-sky-400" />
          <span>Acme Enterprise Security</span>
        </div>

        <div className="relative w-80 hidden md:block">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search CVE, package, commit SHA or secret rule..."
            className="w-full pl-9 pr-4 py-1.5 bg-slate-900/90 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-sky-500 transition-colors"
          />
        </div>
      </div>

      {/* Right User Bar */}
      <div className="flex items-center gap-4">
        <button
          aria-label="Security alerts and notifications"
          className="p-2 rounded-lg bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800 transition-colors relative"
        >
          <Bell className="w-4 h-4" />
          <span className="w-2 h-2 rounded-full bg-sky-500 absolute top-1.5 right-1.5" />
        </button>

        <div className="flex items-center gap-3 pl-2 border-l border-slate-800">
          <div className="w-8 h-8 rounded-full bg-gradient-to-tr from-sky-600 to-indigo-600 flex items-center justify-center text-white text-xs font-bold ring-2 ring-slate-800">
            SL
          </div>
          <div className="flex flex-col hidden sm:block text-left">
            <span className="text-xs font-semibold text-slate-200 leading-none">Security Lead</span>
            <span className="text-[10px] text-slate-400 font-medium mt-0.5">secops@acme.com</span>
          </div>
        </div>
      </div>
    </header>
  );
}
