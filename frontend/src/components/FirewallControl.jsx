
import { useState, useEffect, useCallback } from "react";

import {
  ShieldCheck,
  Play,
  Square,
  RefreshCw,
  Network,
  Activity,
  AlertTriangle,
} from "lucide-react";

import { api } from "../services/api";

export default function FirewallControl() {

  const [engine, setEngine] = useState(null);
  const [interfaces, setInterfaces] = useState("");
  const [iface, setIface] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const refreshStatus = useCallback(async () => {
    try {
      const data = await api.engineStatus();
      setEngine(data);
    } catch (err) {
      setEngine(null);
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    refreshStatus();

    const timer = setInterval(
      refreshStatus,
      3000
    );

    return () => clearInterval(timer);
  }, [refreshStatus]);

  async function loadInterfaces() {
    setError("");

    try {
      const data = await api.interfaces();

      setInterfaces(
        typeof data.interfaces === "string"
          ? data.interfaces
          : JSON.stringify(data.interfaces, null, 2)
      );
    } catch (err) {
      setError(err.message);
    }
  }

  async function control(action) {

    if (busy) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      let result;

      if (action === "start") {
        result = await api.startEngine(
          iface.trim() || null
        );
      }

      if (action === "stop") {
        result = await api.stopEngine();
      }

      if (action === "restart") {
        result = await api.restartEngine(
          iface.trim() || null
        );
      }

      setEngine(result);

      setMessage(
        `Engine command completed: ${result.status}`
      );

      await refreshStatus();

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  const running = engine?.running === true;

  const known = engine !== null;

  const buttonStyle =
    "flex items-center justify-center gap-2 px-5 py-3 rounded-lg font-medium transition disabled:opacity-40 disabled:cursor-not-allowed";

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">

      {/* Header */}

      <div className="flex items-center justify-between flex-wrap gap-4">

        <div className="flex items-center gap-3">

          <ShieldCheck
            size={32}
            className="text-cyan-400"
          />

          <div>
            <h2 className="text-xl font-bold">
              Firewall Control Center
            </h2>

            <p className="text-sm text-slate-400 mt-1">
              Manage the firewall engine
            </p>
          </div>

        </div>

        <div className={`flex items-center gap-2 px-4 py-2 rounded-full ${
          !known
            ? "bg-yellow-500/10 text-yellow-400"
            : running
              ? "bg-green-500/10 text-green-400"
              : "bg-red-500/10 text-red-400"
        }`}>

          <span className="w-2 h-2 rounded-full bg-current" />

          {!known
            ? "UNKNOWN"
            : running
              ? "RUNNING"
              : "STOPPED"}

        </div>

      </div>

      {/* Engine Information */}

      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">

        {[
          {
            label: "Engine Process",
            value: !known
              ? "Unknown"
              : running
                ? "Running"
                : "Stopped",
          },
          {
            label: "Process ID",
            value: engine?.pid ?? "-",
          },
          {
            label: "Operation Mode",
            value: engine?.mode?.toUpperCase() ?? "-",
          },
          {
            label: "Dry Run",
            value: !known
              ? "Unknown"
              : engine.dry_run
                ? "Enabled"
                : "Disabled",
          },
        ].map(item => (

          <div
            key={item.label}
            className="bg-slate-950 border border-slate-800 rounded-lg p-4"
          >

            <p className="text-xs text-slate-400">
              {item.label}
            </p>

            <p className="text-lg font-bold text-cyan-400 mt-2">
              {item.value}
            </p>

          </div>

        ))}

      </div>

      {/* Network Interface */}

      <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">

        <div className="flex items-center gap-2">

          <Network
            size={19}
            className="text-cyan-400"
          />

          <h3 className="font-medium">
            Network Interface
          </h3>

        </div>

        <div className="flex flex-wrap gap-3">

          <input
            value={iface}
            onChange={e => setIface(e.target.value)}
            disabled={busy}
            placeholder="Interface name (optional)"
            className="flex-1 min-w-[200px] bg-slate-900 border border-slate-700 rounded-lg px-4 py-3 outline-none focus:border-cyan-500"
          />

          <button
            onClick={loadInterfaces}
            disabled={busy}
            className={`${buttonStyle} bg-slate-800 text-cyan-400 hover:bg-slate-700`}
          >
            <Network size={18} />
            Show Interfaces
          </button>

        </div>

        <p className="text-xs text-slate-500">
          Leave empty to use the configured or default interface.
        </p>

        {interfaces && (
          <pre className="bg-slate-900 border border-slate-800 rounded-lg p-4 text-xs text-slate-300 overflow-auto max-h-64">
            {interfaces}
          </pre>
        )}

        <p className="text-sm text-slate-400">
          Selected running interface: {engine?.interface ?? "Default / unavailable"}
        </p>

      </div>

      {/* Engine Controls */}

      <div className="flex flex-wrap gap-3">

        <button
          disabled={busy || !known || running}
          onClick={() => control("start")}
          className={`${buttonStyle} bg-green-600 hover:bg-green-500 text-white`}
        >
          <Play size={18} />
          Start Firewall
        </button>

        <button
          disabled={busy || !known || !running}
          onClick={() => control("stop")}
          className={`${buttonStyle} bg-red-600 hover:bg-red-500 text-white`}
        >
          <Square size={18} />
          Stop Firewall
        </button>

        <button
          disabled={busy || !known || !running}
          onClick={() => control("restart")}
          className={`${buttonStyle} bg-blue-600 hover:bg-blue-500 text-white`}
        >
          <RefreshCw size={18} />
          Restart Firewall
        </button>

        <button
          disabled={busy}
          onClick={refreshStatus}
          className={`${buttonStyle} bg-slate-800 text-slate-300 hover:bg-slate-700`}
        >
          <Activity size={18} />
          Refresh Status
        </button>

      </div>

      {busy && (
        <p className="text-sm text-cyan-400">
          Processing engine command...
        </p>
      )}

      {message && (
        <div className="bg-green-500/10 border border-green-500/20 rounded-lg p-3 text-sm text-green-400">
          {message}
        </div>
      )}

      {error && (
        <div className="bg-red-500/10 border border-red-500/20 rounded-lg p-3 text-sm text-red-400">
          {error}
        </div>
      )}

      {/* Safety Information */}

      <div className="flex items-start gap-3 bg-yellow-500/5 border border-yellow-500/20 rounded-lg p-4">

        <AlertTriangle
          size={20}
          className="text-yellow-400 shrink-0"
        />

        <div>
          <p className="text-sm font-medium text-yellow-400">
            Safe Monitoring Mode
          </p>

          <p className="text-xs text-slate-400 mt-1">
            Dashboard-controlled startup requires monitor mode
            and dry-run enabled. Process status does not
            guarantee successful packet capture.
          </p>
        </div>

      </div>

    </div>
  );
}
