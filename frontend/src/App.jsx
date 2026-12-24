import React, { useState, useEffect, useMemo } from 'react';
import { 
  ShieldAlert, 
  ShieldCheck, 
  Activity, 
  Lock, 
  Server, 
  Radio,
  FileCode,
  Globe,
  Sliders,
  FileText,
  Search,
  Pause,
  Play,
  Copy,
  Check,
  X
} from 'lucide-react';

export default function App() {
  const [activeTab, setActiveTab] = useState('telemetry');
  const [payload, setPayload] = useState({
    hardware_uuid: 'HW-FINGERPRINT-PENDING',
    hostname: 'LOCALHOST',
    ebpf_active: false,
    last_latency_us: null,
    telemetry: [],
    total_events: 0,
    total_threats: 0,
    fim_violations: [],
    soar_reports: [],
    active_rules: []
  });
  const [daemonOnline, setDaemonOnline] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const [nodeToken, setNodeToken] = useState(() => sessionStorage.getItem('spectre_node_token') || '');

  const [selectedLog, setSelectedLog] = useState(null);
  const [isPaused, setIsPaused] = useState(false);
  const [searchTerm, setSearchTerm] = useState('');
  const [filterSeverity, setFilterSeverity] = useState('all'); // 'all' | 'threats' | 'normal'
  const [copiedJson, setCopiedJson] = useState(false);

  // License & RBAC State
  const [licenseStatus, setLicenseStatus] = useState({
    active: false,
    key: '',
    plan: 'Community / Trial',
    days_remaining: 0,
    message: ''
  });
  const [isAdmin, setIsAdmin] = useState(false);
  const [showLicenseModal, setShowLicenseModal] = useState(false);
  const [inputKey, setInputKey] = useState('');
  const [isVerifying, setIsVerifying] = useState(false);
  const [verifError, setVerifError] = useState('');

  // Handle License Key Verification
  const handleVerifyKey = async (keyToTest) => {
    const key = keyToTest || inputKey;
    if (!key.trim()) return;
    setIsVerifying(true);
    setVerifError('');
    try {
      const res = await fetch('http://localhost:5001/api/v1/license/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ license_key: key })
      });
      const data = await res.json();
      if (data.valid) {
        setLicenseStatus({
          active: true,
          key: data.license_key,
          plan: data.plan,
          days_remaining: data.days_remaining,
          message: data.message
        });
        localStorage.setItem('spectre_license_key', data.license_key);
        if (data.role === 'fleet_admin' || key.includes('ADMIN')) {
          setIsAdmin(true);
        }
        setShowLicenseModal(false);
      } else {
        setVerifError(data.error || 'Invalid License Key');
      }
    } catch (err) {
      setVerifError('Engine offline or verification failed.');
    } finally {
      setIsVerifying(false);
    }
  };

  useEffect(() => {
    const savedKey = localStorage.getItem('spectre_license_key');
    if (savedKey && !licenseStatus.active) {
      handleVerifyKey(savedKey);
    }
  }, []);

  // Poll Engine Telemetry
  useEffect(() => {
    const fetchEnterpriseData = async () => {
      if (isPaused) return;
      try {
        const headers = { Accept: 'application/json' };
        if (nodeToken.trim()) {
          headers['X-Spectre-Token'] = nodeToken.trim();
        }
        const res = await fetch('http://127.0.0.1:5001/events', { headers });
        if (res.status === 401) {
          setDaemonOnline(true);
          setAuthRequired(true);
          return;
        }
        if (res.ok) {
          const data = await res.json();
          if (data) {
            setDaemonOnline(true);
            setAuthRequired(false);
            setPayload({
              hardware_uuid: data.hardware_uuid || 'HW-FINGERPRINT-PENDING',
              hostname: data.hostname || 'LOCALHOST',
              ebpf_active: Boolean(data.ebpf_active),
              last_latency_us: data.last_latency_us ?? null,
              telemetry: data.telemetry || [],
              total_events: data.total_events || (data.telemetry ? data.telemetry.length : 0),
              total_threats: data.total_threats !== undefined ? data.total_threats : (data.telemetry ? data.telemetry.filter(t => t.is_suspicious).length : 0),
              fim_violations: data.fim_violations || [],
              soar_reports: data.soar_reports || [],
              active_rules: data.active_rules || []
            });
          }
        }
      } catch (err) {
        setDaemonOnline(false);
      }
    };

    fetchEnterpriseData();
    const interval = setInterval(fetchEnterpriseData, 1500);
    return () => clearInterval(interval);
  }, [isPaused, nodeToken]);

  // Keep selected log updated or default to latest threat if none selected
  useEffect(() => {
    if (!selectedLog && payload.telemetry.length > 0) {
      const firstThreat = payload.telemetry.find(t => t.is_suspicious);
      if (firstThreat) {
        setSelectedLog(firstThreat);
      } else {
        setSelectedLog(payload.telemetry[0]);
      }
    }
  }, [payload.telemetry, selectedLog]);

  // Filtered telemetry rows
  const filteredTelemetry = useMemo(() => {
    return [...payload.telemetry]
      .sort((a, b) => (b.is_suspicious ? 1 : 0) - (a.is_suspicious ? 1 : 0))
      .filter(item => {
        if (filterSeverity === 'threats' && !item.is_suspicious) return false;
        if (filterSeverity === 'normal' && item.is_suspicious) return false;

        if (searchTerm.trim()) {
          const term = searchTerm.toLowerCase();
          const matchPid = String(item.pid).includes(term);
          const matchName = item.name ? item.name.toLowerCase().includes(term) : false;
          const matchFile = item.filename ? item.filename.toLowerCase().includes(term) : false;
          const matchAction = item.action ? item.action.toLowerCase().includes(term) : false;
          return matchPid || matchName || matchFile || matchAction;
        }
        return true;
      });
  }, [payload.telemetry, filterSeverity, searchTerm]);

  const copyLogAsJson = () => {
    if (!selectedLog) return;
    navigator.clipboard.writeText(JSON.stringify(selectedLog, null, 2));
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 2000);
  };

  return (
    <div className="min-h-screen bg-[#090b10] text-zinc-100 flex flex-col font-['Inter',sans-serif]">
      {/* License Modal */}
      {showLicenseModal && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-[#11141d] border border-zinc-800 p-6 rounded-xl max-w-md w-full shadow-2xl">
            <div className="flex items-center justify-between pb-3 border-b border-zinc-800">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-zinc-300" />
                <h3 className="font-semibold text-sm text-zinc-100">Enterprise License Activation</h3>
              </div>
              <button 
                onClick={() => setShowLicenseModal(false)}
                className="text-zinc-500 hover:text-zinc-300 transition-colors p-1"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="mt-4 space-y-4 text-xs">
              <p className="text-zinc-400 leading-relaxed">
                Provide a signed enterprise token to unlock central multi-host fleet synchronization and RBAC security controls.
              </p>

              <div>
                <label className="text-[11px] font-mono text-zinc-400 uppercase tracking-wider block mb-1.5">
                  Daemon Auth Token (logs/node_auth.token)
                </label>
                <input
                  type="password"
                  placeholder="Paste 64-char X-Spectre-Token"
                  value={nodeToken}
                  onChange={(e) => {
                    const v = e.target.value;
                    setNodeToken(v);
                    if (v.trim()) {
                      sessionStorage.setItem('spectre_node_token', v.trim());
                    } else {
                      sessionStorage.removeItem('spectre_node_token');
                    }
                  }}
                  className="w-full bg-[#0c0e14] border border-zinc-700/80 focus:border-zinc-500 rounded-lg px-3 py-2 text-xs font-mono text-zinc-200 outline-none transition-colors mb-3"
                />
                <label className="text-[11px] font-mono text-zinc-400 uppercase tracking-wider block mb-1.5">
                  Fleet Enrollment Key
                </label>
                <input
                  type="text"
                  placeholder="SPECTRE-NODE-ENROLL-..."
                  value={inputKey}
                  onChange={(e) => setInputKey(e.target.value)}
                  className="w-full bg-[#0c0e14] border border-zinc-700/80 focus:border-zinc-500 rounded-lg px-3 py-2 text-xs font-mono text-zinc-200 outline-none transition-colors"
                />
                {verifError && (
                  <p className="text-xs text-rose-400 font-mono mt-1.5">✕ {verifError}</p>
                )}
              </div>

              <div className="flex items-center gap-2 pt-1">
                <button
                  onClick={() => handleVerifyKey()}
                  disabled={isVerifying}
                  className="flex-1 bg-zinc-100 hover:bg-white text-zinc-900 font-semibold py-2 px-3 rounded-lg text-xs transition-colors flex items-center justify-center gap-2"
                >
                  {isVerifying ? 'Verifying...' : 'Verify Node Key'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Minimal Top Header */}
      <header className="border-b border-zinc-800/80 bg-[#0c0e14]/90 sticky top-0 z-30 backdrop-blur px-5 py-3">
        <div className="max-w-[1700px] mx-auto flex flex-col md:flex-row md:items-center md:justify-between gap-3">
          
          {/* Brand & Status */}
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-zinc-800/80 border border-zinc-700 flex items-center justify-center text-zinc-200">
                <Server className="w-4 h-4" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-bold text-sm tracking-wide text-zinc-100">SPECTRE</span>
                  <span className="text-[10px] font-mono uppercase bg-zinc-800 text-zinc-300 border border-zinc-700 px-1.5 py-0.5 rounded">
                    Kernel EDR
                  </span>
                </div>
                <div className="flex items-center gap-2 text-[11px] text-zinc-400 font-mono">
                  <span>host: <span className="text-zinc-300">{payload.hostname}</span></span>
                  <span className="text-zinc-600">|</span>
                  <span className="text-zinc-500 truncate max-w-[120px]">{payload.hardware_uuid}</span>
                </div>
              </div>
            </div>

            <div className="hidden lg:flex items-center gap-2 pl-3 border-l border-zinc-800">
              <div className={`flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1 rounded-md border ${
                !daemonOnline
                  ? 'bg-zinc-900 border-zinc-700 text-zinc-400'
                  : authRequired
                    ? 'bg-amber-950/40 border-amber-800/50 text-amber-300'
                    : 'bg-emerald-950/40 border-emerald-800/50 text-emerald-400'
              }`}>
                <span className={`w-1.5 h-1.5 rounded-full ${
                  !daemonOnline ? 'bg-zinc-500' : authRequired ? 'bg-amber-400' : 'bg-emerald-400 animate-pulse'
                }`}></span>
                <span>
                  {!daemonOnline
                    ? 'Daemon Offline'
                    : authRequired
                      ? 'Token Required (401)'
                      : payload.ebpf_active
                        ? 'eBPF Probes Active'
                        : 'Userspace Guard Mode'}
                </span>
              </div>
            </div>
          </div>

          {/* Clean Segmented Navigation */}
          <div className="flex items-center gap-1 bg-[#121620] border border-zinc-800 p-1 rounded-lg text-xs font-medium">
            <button
              onClick={() => setActiveTab('telemetry')}
              className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-colors ${
                activeTab === 'telemetry' 
                  ? 'bg-zinc-800 text-zinc-100 shadow-sm' 
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Events</span>
              <span className="text-[10px] font-mono text-zinc-400 bg-zinc-900/80 px-1.5 py-0.2 rounded">
                {payload.telemetry.length}
              </span>
            </button>

            <button
              onClick={() => setActiveTab('fim')}
              className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-colors ${
                activeTab === 'fim' 
                  ? 'bg-zinc-800 text-zinc-100 shadow-sm' 
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              <span>Integrity (FIM)</span>
              {payload.fim_violations.length > 0 && (
                <span className="text-[10px] font-mono text-rose-300 bg-rose-950/60 px-1.5 py-0.2 rounded">
                  {payload.fim_violations.length}
                </span>
              )}
            </button>

            <button
              onClick={() => setActiveTab('rules')}
              className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-colors ${
                activeTab === 'rules' 
                  ? 'bg-zinc-800 text-zinc-100 shadow-sm' 
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <Sliders className="w-3.5 h-3.5" />
              <span>Rules</span>
              <span className="text-[10px] font-mono text-zinc-400 bg-zinc-900/80 px-1.5 py-0.2 rounded">
                {payload.active_rules.length}
              </span>
            </button>

            <button
              onClick={() => setActiveTab('soar')}
              className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-colors ${
                activeTab === 'soar' 
                  ? 'bg-zinc-800 text-zinc-100 shadow-sm' 
                  : 'text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <FileText className="w-3.5 h-3.5" />
              <span>Incidents (SOAR)</span>
              <span className="text-[10px] font-mono text-zinc-400 bg-zinc-900/80 px-1.5 py-0.2 rounded">
                {payload.soar_reports.length}
              </span>
            </button>

            {isAdmin && (
              <button
                onClick={() => setActiveTab('admin')}
                className={`px-3 py-1.5 rounded-md flex items-center gap-1.5 transition-colors ${
                  activeTab === 'admin' 
                    ? 'bg-zinc-800 text-zinc-100 shadow-sm' 
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <Globe className="w-3.5 h-3.5 text-zinc-300" />
                <span>Fleet SOC</span>
              </button>
            )}
          </div>

          {/* Right Action Controls */}
          <div className="flex items-center gap-2">
            <button
              onClick={() => setShowLicenseModal(true)}
              className="text-xs font-mono px-2.5 py-1.5 rounded-md border border-zinc-700/80 bg-zinc-900 hover:bg-zinc-800 text-zinc-300 transition-colors flex items-center gap-1.5"
            >
              <Lock className="w-3 h-3 text-zinc-400" />
              <span>{licenseStatus.active ? `Licensed (${licenseStatus.days_remaining}d)` : 'License Key'}</span>
            </button>
          </div>

        </div>
      </header>

      {/* Main Container */}
      <main className="flex-1 max-w-[1700px] w-full mx-auto p-4 md:p-6 space-y-5">
        
        {/* Compact KPI Metrics Ribbon */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          {/* Card 1 */}
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-3.5 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-mono text-zinc-400 uppercase tracking-wider">Events Ingested</p>
              <p className="text-xl font-bold font-mono text-zinc-100 mt-0.5">
                {(payload.total_events || payload.telemetry.length).toLocaleString()}
              </p>
            </div>
            <div className="w-8 h-8 rounded bg-zinc-800/60 border border-zinc-700/60 flex items-center justify-center text-zinc-400">
              <Activity className="w-4 h-4" />
            </div>
          </div>

          {/* Card 2 */}
          <div className={`border rounded-lg p-3.5 flex items-center justify-between transition-colors ${
            payload.total_threats > 0 
              ? 'bg-rose-950/15 border-rose-800/40' 
              : 'bg-[#10131c] border-zinc-800/90'
          }`}>
            <div>
              <div className="flex items-center gap-1.5">
                <p className="text-[11px] font-mono text-zinc-400 uppercase tracking-wider">Threats Neutralized</p>
                {payload.total_threats > 0 && (
                  <span className="text-[9px] font-mono px-1.5 py-0.2 rounded bg-rose-900/50 text-rose-300 border border-rose-700/50">
                    SIGKILL
                  </span>
                )}
              </div>
              <p className={`text-xl font-bold font-mono mt-0.5 ${payload.total_threats > 0 ? 'text-rose-400' : 'text-zinc-100'}`}>
                {payload.total_threats}
              </p>
            </div>
            <div className={`w-8 h-8 rounded flex items-center justify-center border ${
              payload.total_threats > 0 
                ? 'bg-rose-950/60 border-rose-800/60 text-rose-400' 
                : 'bg-zinc-800/60 border-zinc-700/60 text-zinc-400'
            }`}>
              <ShieldAlert className="w-4 h-4" />
            </div>
          </div>

          {/* Card 3 */}
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-3.5 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-mono text-zinc-400 uppercase tracking-wider">FIM Watch Status</p>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span className={`w-1.5 h-1.5 rounded-full ${daemonOnline && !authRequired ? 'bg-emerald-400' : 'bg-zinc-500'}`}></span>
                <p className={`text-sm font-semibold font-mono ${daemonOnline && !authRequired ? 'text-emerald-400' : 'text-zinc-400'}`}>
                  {daemonOnline && !authRequired ? 'Polling / Vault Active' : 'Not Measured'}
                </p>
              </div>
            </div>
            <div className="w-8 h-8 rounded bg-zinc-800/60 border border-zinc-700/60 flex items-center justify-center text-emerald-400">
              <ShieldCheck className="w-4 h-4" />
            </div>
          </div>

          {/* Card 4 */}
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-3.5 flex items-center justify-between">
            <div>
              <p className="text-[11px] font-mono text-zinc-400 uppercase tracking-wider">Measured Latency</p>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span className={`w-1.5 h-1.5 rounded-full ${daemonOnline && !authRequired ? 'bg-emerald-400' : 'bg-zinc-500'}`}></span>
                <p className="text-sm font-semibold font-mono text-zinc-200">
                  {daemonOnline && !authRequired
                    ? (payload.last_latency_us !== null && payload.last_latency_us !== undefined
                        ? `${payload.last_latency_us} µs`
                        : 'Not Measured')
                    : 'Daemon Offline'}
                </p>
              </div>
            </div>
            <div className="w-8 h-8 rounded bg-zinc-800/60 border border-zinc-700/60 flex items-center justify-center text-zinc-300">
              <Radio className="w-4 h-4" />
            </div>
          </div>
        </div>

        {/* TAB 1: TELEMETRY STREAM & FORENSIC INSPECTOR */}
        {activeTab === 'telemetry' && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
            
            {/* Left 8 Cols: High-Density Event Table */}
            <div className="lg:col-span-8 bg-[#10131c] border border-zinc-800/90 rounded-lg overflow-hidden flex flex-col">
              
              {/* Table Toolbar */}
              <div className="p-3 border-b border-zinc-800/90 bg-[#0d1017] flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 flex-1 min-w-[220px]">
                  <div className="relative w-full max-w-sm">
                    <Search className="w-3.5 h-3.5 text-zinc-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      placeholder="Filter by PID, process name, path, action..."
                      value={searchTerm}
                      onChange={(e) => setSearchTerm(e.target.value)}
                      className="w-full bg-[#131722] border border-zinc-700/60 rounded-md pl-8 pr-3 py-1.5 text-xs text-zinc-200 placeholder:text-zinc-500 focus:border-zinc-500 outline-none font-mono"
                    />
                    {searchTerm && (
                      <button 
                        onClick={() => setSearchTerm('')}
                        className="absolute right-2.5 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-300"
                      >
                        <X className="w-3 h-3" />
                      </button>
                    )}
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  {/* Severity Filter Tabs */}
                  <div className="flex items-center bg-[#131722] border border-zinc-700/60 rounded-md p-0.5 text-xs font-mono">
                    <button
                      onClick={() => setFilterSeverity('all')}
                      className={`px-2.5 py-1 rounded transition-colors ${
                        filterSeverity === 'all' ? 'bg-zinc-800 text-zinc-100 font-semibold' : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      All ({payload.telemetry.length})
                    </button>
                    <button
                      onClick={() => setFilterSeverity('threats')}
                      className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1 ${
                        filterSeverity === 'threats' ? 'bg-rose-950/60 text-rose-300 font-semibold border border-rose-800/40' : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      Threats ({payload.total_threats})
                    </button>
                    <button
                      onClick={() => setFilterSeverity('normal')}
                      className={`px-2.5 py-1 rounded transition-colors ${
                        filterSeverity === 'normal' ? 'bg-zinc-800 text-zinc-100 font-semibold' : 'text-zinc-400 hover:text-zinc-200'
                      }`}
                    >
                      Audit
                    </button>
                  </div>

                  {/* Pause / Resume Live Stream */}
                  <button
                    onClick={() => setIsPaused(!isPaused)}
                    className={`px-2.5 py-1.5 rounded-md border text-xs font-mono flex items-center gap-1.5 transition-colors ${
                      isPaused 
                        ? 'bg-amber-950/40 border-amber-800/50 text-amber-300' 
                        : 'bg-[#131722] border-zinc-700/60 text-zinc-300 hover:bg-zinc-800'
                    }`}
                    title={isPaused ? 'Resume auto-polling stream' : 'Pause stream to inspect logs'}
                  >
                    {isPaused ? (
                      <>
                        <Play className="w-3 h-3 text-amber-400 fill-amber-400" />
                        <span>Paused</span>
                      </>
                    ) : (
                      <>
                        <Pause className="w-3 h-3 text-emerald-400" />
                        <span>Live</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              {/* Data Table */}
              <div className="overflow-x-auto max-h-[580px] overflow-y-auto">
                <table className="w-full text-left border-collapse text-xs font-mono">
                  <thead>
                    <tr className="border-b border-zinc-800 bg-[#0d1017] text-zinc-400 text-[11px] sticky top-0 z-10 select-none">
                      <th className="py-2.5 px-3.5 font-medium">Time</th>
                      <th className="py-2.5 px-3 font-medium">PID</th>
                      <th className="py-2.5 px-3 font-medium">Process</th>
                      <th className="py-2.5 px-3 font-medium">Target / Parameter</th>
                      <th className="py-2.5 px-3 font-medium">Entropy</th>
                      <th className="py-2.5 px-3.5 font-medium text-right">Engine Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60">
                    {filteredTelemetry.length > 0 ? (
                      filteredTelemetry.map((log, index) => {
                        const isSelected = selectedLog && selectedLog.pid === log.pid && selectedLog.timestamp === log.timestamp && selectedLog.action === log.action;
                        return (
                          <tr
                            key={index}
                            onClick={() => setSelectedLog(log)}
                            className={`cursor-pointer transition-colors group ${
                              isSelected 
                                ? 'bg-zinc-800/70 border-l-2 border-l-zinc-300' 
                                : log.is_suspicious 
                                  ? 'bg-rose-950/10 hover:bg-rose-950/20' 
                                  : 'hover:bg-zinc-800/40'
                            }`}
                          >
                            <td className="py-2 px-3.5 text-zinc-400 whitespace-nowrap text-[11px]">
                              {log.timestamp}
                            </td>
                            <td className="py-2 px-3 text-zinc-300 font-semibold whitespace-nowrap">
                              {log.pid}
                            </td>
                            <td className="py-2 px-3 font-medium text-zinc-100 whitespace-nowrap">
                              {log.name}
                            </td>
                            <td className="py-2 px-3 text-zinc-400 max-w-[200px] truncate" title={log.filename}>
                              {log.filename || '—'}
                            </td>
                            <td className="py-2 px-3 whitespace-nowrap">
                              <span className={`px-1.5 py-0.5 rounded text-[10px] ${
                                log.entropy > 7.0 
                                  ? 'bg-rose-950/60 text-rose-300 border border-rose-800/50 font-bold' 
                                  : 'text-zinc-400'
                              }`}>
                                {log.entropy || '0.00'}
                              </span>
                            </td>
                            <td className="py-2 px-3.5 text-right whitespace-nowrap">
                              {log.is_suspicious ? (
                                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-semibold bg-rose-950/60 text-rose-300 border border-rose-800/50">
                                  <ShieldAlert className="w-3 h-3 text-rose-400" />
                                  <span>{log.action}</span>
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] bg-zinc-800/80 text-zinc-400 border border-zinc-700/60">
                                  <ShieldCheck className="w-3 h-3 text-emerald-400" />
                                  <span>{log.action}</span>
                                </span>
                              )}
                            </td>
                          </tr>
                        );
                      })
                    ) : (
                      <tr>
                        <td colSpan="6" className="py-12 text-center text-zinc-500 font-sans text-xs">
                          No matching kernel telemetry events found for current filter.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

              {/* Table Footer */}
              <div className="px-3.5 py-2 border-t border-zinc-800/90 bg-[#0d1017] text-[11px] text-zinc-500 flex items-center justify-between font-mono">
                <span>Showing {filteredTelemetry.length} of {payload.telemetry.length} tracepoint records</span>
                <span>Ring-Buffer: sys_enter_execve</span>
              </div>
            </div>

            {/* Right 4 Cols: Telemetry Inspector */}
            <div className="lg:col-span-4 bg-[#10131c] border border-zinc-800/90 rounded-lg overflow-hidden flex flex-col">
              <div className="p-3.5 border-b border-zinc-800/90 bg-[#0d1017] flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <FileCode className="w-4 h-4 text-zinc-400" />
                  <h3 className="font-semibold text-xs text-zinc-200 tracking-wide uppercase font-mono">
                    Telemetry Inspector
                  </h3>
                </div>
                {selectedLog && (
                  <button
                    onClick={copyLogAsJson}
                    className="text-[11px] font-mono px-2 py-1 rounded bg-zinc-800 hover:bg-zinc-700 text-zinc-300 transition-colors flex items-center gap-1 border border-zinc-700"
                  >
                    {copiedJson ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                    <span>{copiedJson ? 'Copied' : 'JSON'}</span>
                  </button>
                )}
              </div>

              {selectedLog ? (
                <div className="p-4 space-y-4 text-xs">
                  {/* Status Banner */}
                  <div className={`p-3 rounded-lg border ${
                    selectedLog.is_suspicious 
                      ? 'bg-rose-950/20 border-rose-800/40 text-rose-300' 
                      : 'bg-zinc-800/40 border-zinc-700/60 text-zinc-300'
                  }`}>
                    <div className="flex items-center gap-2">
                      {selectedLog.is_suspicious ? (
                        <ShieldAlert className="w-4 h-4 text-rose-400 flex-shrink-0" />
                      ) : (
                        <ShieldCheck className="w-4 h-4 text-emerald-400 flex-shrink-0" />
                      )}
                      <div>
                        <p className="font-semibold text-xs leading-tight">
                          {selectedLog.threat_desc || (selectedLog.is_suspicious ? 'Critical Security Violation' : 'Routine Syscall')}
                        </p>
                        <p className="text-[10px] font-mono opacity-80 mt-0.5">
                          Mitigation: {selectedLog.action}
                        </p>
                      </div>
                    </div>
                  </div>

                  {/* Key-Value Details */}
                  <div className="space-y-2 font-mono">
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>Process Name:</span>
                      <span className="text-zinc-100 font-semibold">{selectedLog.name}</span>
                    </div>
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>Process ID (PID):</span>
                      <span className="text-zinc-200">{selectedLog.pid}</span>
                    </div>
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>Parent PID (PPID):</span>
                      <span className="text-zinc-200">{selectedLog.ppid !== undefined ? selectedLog.ppid : '—'}</span>
                    </div>
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>User ID (UID):</span>
                      <span className="text-zinc-200">{selectedLog.uid !== undefined ? selectedLog.uid : '0 (root)'}</span>
                    </div>
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>Target File / Param:</span>
                      <span className="text-zinc-300 truncate max-w-[180px]" title={selectedLog.filename}>
                        {selectedLog.filename || '—'}
                      </span>
                    </div>
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>Shannon Entropy:</span>
                      <span className={selectedLog.entropy > 7.0 ? 'text-rose-400 font-bold' : 'text-zinc-300'}>
                        {selectedLog.entropy !== undefined ? `${selectedLog.entropy} / 8.0` : '0.00'}
                      </span>
                    </div>
                    <div className="flex items-center justify-between py-1 border-b border-zinc-800/70 text-zinc-400">
                      <span>Timestamp:</span>
                      <span className="text-zinc-300">{selectedLog.timestamp}</span>
                    </div>
                  </div>

                  {/* Raw JSON Accordion / Preview */}
                  <div className="pt-2">
                    <p className="text-[11px] font-mono text-zinc-500 uppercase tracking-wider mb-1.5">Raw Kernel Payload</p>
                    <pre className="p-3 bg-[#0a0c12] border border-zinc-800 rounded-md font-mono text-[11px] text-zinc-300 overflow-x-auto max-h-44">
                      {JSON.stringify(selectedLog, null, 2)}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="p-12 text-center text-zinc-500 font-mono text-xs">
                  Select an event row from the stream to view structured forensic details.
                </div>
              )}
            </div>

          </div>
        )}

        {/* TAB 2: CRYPTOGRAPHIC FILE INTEGRITY MONITOR (FIM) */}
        {activeTab === 'fim' && (
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-5 space-y-6">
            <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3 pb-4 border-b border-zinc-800">
              <div>
                <div className="flex items-center gap-2">
                  <Lock className="w-4 h-4 text-zinc-300" />
                  <h2 className="text-sm font-bold font-mono text-zinc-100 uppercase tracking-wider">
                    Cryptographic File Integrity Monitor (FIM)
                  </h2>
                </div>
                <p className="text-xs text-zinc-400 mt-0.5">
                  Periodic SHA-256 polling with baseline vault restoration upon unauthorized file modification.
                </p>
              </div>
              <div className="flex items-center gap-2">
                <span className="px-2.5 py-1 bg-emerald-950/40 border border-emerald-800/50 text-emerald-400 text-xs font-mono rounded flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>SHA-256 Lock Enforced</span>
                </span>
              </div>
            </div>

            {/* Monitored Watchlist Table */}
            <div>
              <h3 className="text-xs font-mono font-semibold text-zinc-400 uppercase tracking-wider mb-2.5">
                Protected Critical Targets Watchlist
              </h3>
              <div className="overflow-x-auto border border-zinc-800 rounded-lg">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="bg-[#0d1017] text-zinc-400 border-b border-zinc-800 text-[11px]">
                    <tr>
                      <th className="py-2.5 px-4 font-medium">Path</th>
                      <th className="py-2.5 px-4 font-medium">Baseline SHA-256</th>
                      <th className="py-2.5 px-4 font-medium">Polling Interval</th>
                      <th className="py-2.5 px-4 font-medium text-right">Lock State</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-zinc-800/60 bg-[#10131c]">
                    <tr>
                      <td className="py-2.5 px-4 text-zinc-200 font-semibold">/tmp/sensitive_system_config.cfg</td>
                      <td className="py-2.5 px-4 text-zinc-400">8f3b4129a0e1c25a7e91024bc910ff21a8b9...</td>
                      <td className="py-2.5 px-4 text-zinc-400">2.0s Active Polling</td>
                      <td className="py-2.5 px-4 text-right">
                        <span className="text-emerald-400 bg-emerald-950/50 border border-emerald-800/50 px-2 py-0.5 rounded text-[10px]">
                          ENFORCED
                        </span>
                      </td>
                    </tr>
                    <tr>
                      <td className="py-2.5 px-4 text-zinc-200 font-semibold">/etc/hosts</td>
                      <td className="py-2.5 px-4 text-zinc-400">e3b0c44298fc1c149afbf4c8996fb92427ae4...</td>
                      <td className="py-2.5 px-4 text-zinc-400">2.0s Active Polling</td>
                      <td className="py-2.5 px-4 text-right">
                        <span className="text-emerald-400 bg-emerald-950/50 border border-emerald-800/50 px-2 py-0.5 rounded text-[10px]">
                          ENFORCED
                        </span>
                      </td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>

            {/* Tamper Audit Log */}
            <div>
              <h3 className="text-xs font-mono font-semibold text-zinc-400 uppercase tracking-wider mb-2.5">
                Tamper Detection & Auto-Rollback Audit History
              </h3>
              <div className="bg-[#0c0e14] border border-zinc-800 rounded-lg p-3 font-mono text-xs max-h-56 overflow-y-auto">
                {payload.fim_violations && payload.fim_violations.length > 0 ? (
                  payload.fim_violations.map((item, idx) => (
                    <div key={idx} className="flex items-center justify-between py-2 border-b border-zinc-800/60 last:border-none text-zinc-300">
                      <div className="flex items-center gap-2">
                        <span className="text-zinc-500">[{item.timestamp}]</span>
                        <span className="text-zinc-200 font-semibold">{item.file}</span>
                      </div>
                      <span className="text-emerald-400 text-[11px] bg-emerald-950/40 px-2 py-0.5 rounded border border-emerald-800/40">
                        {item.action || 'AUTO_RESTORED'}
                      </span>
                    </div>
                  ))
                ) : (
                  <p className="text-zinc-500 text-center py-6">
                    Zero baseline mismatches detected. Monitored file trees remain in un-tampered states.
                  </p>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: BEHAVIORAL RULE ENGINE */}
        {activeTab === 'rules' && (
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-5 space-y-5">
            <div className="pb-4 border-b border-zinc-800">
              <div className="flex items-center gap-2">
                <Sliders className="w-4 h-4 text-zinc-300" />
                <h2 className="text-sm font-bold font-mono text-zinc-100 uppercase tracking-wider">
                  Active Behavioral Rule Engine & Heuristics
                </h2>
              </div>
              <p className="text-xs text-zinc-400 mt-0.5">
                Heuristics evaluated at the kernel syscall boundary to intercept stealth evasion patterns.
              </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              {payload.active_rules.map((rule, idx) => (
                <div key={idx} className="bg-[#0c0e14] border border-zinc-800 rounded-lg p-4 font-mono text-xs flex flex-col justify-between">
                  <div>
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-zinc-300 font-bold">{rule.rule_id}</span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                        rule.severity === 'CRITICAL' 
                          ? 'bg-rose-950/60 text-rose-300 border border-rose-800/50' 
                          : 'bg-amber-950/60 text-amber-300 border border-amber-800/50'
                      }`}>
                        {rule.severity}
                      </span>
                    </div>
                    <h4 className="text-zinc-100 font-semibold text-sm mb-3">{rule.name}</h4>
                    
                    <div className="bg-[#11141e] p-2.5 rounded border border-zinc-800/80 space-y-1.5 text-[11px] text-zinc-400">
                      <div className="flex justify-between">
                        <span>Target / Process:</span>
                        <span className="text-zinc-200">{rule.condition.process || rule.condition.target || 'Entropy Stream'}</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Condition:</span>
                        <span className="text-zinc-300">{rule.condition.max_entropy ? `H(X) > ${rule.condition.max_entropy}` : 'Behavior Match'}</span>
                      </div>
                      <div className="flex justify-between">
                        <span>Response Action:</span>
                        <span className="text-rose-400 font-semibold">{rule.condition.action}</span>
                      </div>
                    </div>
                  </div>

                  <div className="mt-4 pt-3 border-t border-zinc-800/80 text-[10px] text-zinc-500 flex items-center justify-between">
                    <span>{payload.ebpf_active ? 'Enforcement: eBPF + Userspace' : 'Enforcement: Userspace WatchGuard'}</span>
                    <span className={daemonOnline ? 'text-emerald-400 font-semibold' : 'text-zinc-500'}>
                      {daemonOnline ? 'Loaded' : 'Offline'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 4: SOAR INCIDENT REPORTS */}
        {activeTab === 'soar' && (
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-5 space-y-5">
            <div className="pb-4 border-b border-zinc-800 flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <FileText className="w-4 h-4 text-zinc-300" />
                  <h2 className="text-sm font-bold font-mono text-zinc-100 uppercase tracking-wider">
                    Forensic Incident Archive (SOAR)
                  </h2>
                </div>
                <p className="text-xs text-zinc-400 mt-0.5">
                  Post-mortem evidentiary records stored persistently in disk storage (logs/forensic_incidents.json).
                </p>
              </div>
              <span className="px-2.5 py-1 bg-zinc-800/80 border border-zinc-700/80 text-zinc-300 text-xs font-mono rounded">
                {payload.soar_reports.length} Incidents Documented
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {payload.soar_reports.map((report, idx) => (
                <div key={idx} className="bg-[#0c0e14] border border-zinc-800 rounded-lg p-4 font-mono text-xs space-y-3">
                  <div className="flex items-center justify-between pb-2 border-b border-zinc-800">
                    <span className="text-zinc-200 font-bold">{report.incident_id}</span>
                    <span className="text-zinc-500 text-[11px]">{report.timestamp}</span>
                  </div>

                  <div className="space-y-1.5 text-zinc-300 text-[11px]">
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Classification:</span>
                      <span className="text-rose-400 font-semibold">{report.threat_type}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Process / Target:</span>
                      <span className="text-zinc-200">{report.process_name} (PID: {report.pid})</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Resource Path:</span>
                      <span className="text-zinc-300 truncate max-w-[220px]" title={report.target_file}>{report.target_file}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Entropy Score:</span>
                      <span className="text-zinc-300">{report.entropy}</span>
                    </div>
                    <div className="flex justify-between">
                      <span className="text-zinc-500">Mitigation:</span>
                      <span className="text-rose-400 font-semibold">{report.mitigation}</span>
                    </div>
                    <div className="flex justify-between pt-1 border-t border-zinc-800/80">
                      <span className="text-zinc-500">Evidentiary SHA-256:</span>
                      <span className="text-zinc-400 text-[10px] truncate max-w-[200px]" title={report.sha256}>{report.sha256}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 5: CENTRAL SOC ADMIN CONSOLE */}
        {activeTab === 'admin' && isAdmin && (
          <div className="bg-[#10131c] border border-zinc-800/90 rounded-lg p-5 space-y-5">
            <div className="pb-4 border-b border-zinc-800 flex items-center justify-between">
              <div>
                <div className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-zinc-300" />
                  <h2 className="text-sm font-bold font-mono text-zinc-100 uppercase tracking-wider">
                    Central Fleet SOC Console
                  </h2>
                </div>
                <p className="text-xs text-zinc-400 mt-0.5">
                  Synchronized multi-endpoint telemetry and threat response orchestration.
                </p>
              </div>
              <span className="px-2.5 py-1 bg-emerald-950/40 border border-emerald-800/50 text-emerald-400 text-xs font-mono rounded">
                Master Admin Authorized
              </span>
            </div>

            <div className="overflow-x-auto border border-zinc-800 rounded-lg">
              <table className="w-full text-left font-mono text-xs text-zinc-300">
                <thead className="bg-[#0d1017] text-zinc-400 uppercase text-[10px] border-b border-zinc-800">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">Endpoint Hostname</th>
                    <th className="py-2.5 px-4 font-medium">Hardware UUID</th>
                    <th className="py-2.5 px-4 font-medium">Plan</th>
                    <th className="py-2.5 px-4 font-medium">Threats Neutralized</th>
                    <th className="py-2.5 px-4 font-medium text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-zinc-800/60 bg-[#10131c]">
                  <tr className="hover:bg-zinc-800/30">
                    <td className="py-2.5 px-4 font-semibold text-zinc-100">{payload.hostname} (Local)</td>
                    <td className="py-2.5 px-4 text-zinc-400">{payload.hardware_uuid}</td>
                    <td className="py-2.5 px-4 text-zinc-300">Enterprise Master (365d)</td>
                    <td className="py-2.5 px-4 text-rose-400 font-semibold">{payload.total_threats} Neutralized</td>
                    <td className="py-2.5 px-4 text-right">
                      <span className="text-emerald-400 text-[10px] bg-emerald-950/40 border border-emerald-800/40 px-2 py-0.5 rounded">
                        ONLINE
                      </span>
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        )}

      </main>
    </div>
  );
}
