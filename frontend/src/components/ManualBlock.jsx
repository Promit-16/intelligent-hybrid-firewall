
import { useState, useEffect, useCallback } from "react";
import {
  Ban,
  ShieldCheck,
  Unlock,
  AlertTriangle,
} from "lucide-react";

import { api } from "../services/api";

export default function ManualBlock() {
  const [ip, setIp] = useState("");
  const [reason, setReason] = useState("");
  const [duration, setDuration] = useState(600);
  const [mode, setMode] = useState("simulation");
  const [confirmed, setConfirmed] = useState(false);

  const [blocks, setBlocks] = useState([]);
  const [actualEnabled, setActualEnabled] = useState(false);
  const [actualCount, setActualCount] = useState(0);
  const [simulatedCount, setSimulatedCount] = useState(0);

  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const refresh = useCallback(async () => {
    try {
      const data = await api.manualBlocks();

      setBlocks(data.blocks || []);
      setActualEnabled(data.actual_enabled === true);
      setActualCount(data.actual_count || 0);
      setSimulatedCount(data.simulated_count || 0);

    } catch (err) {
      setError(err.message);
    }
  }, []);

  useEffect(() => {
    refresh();

    const timer = setInterval(refresh, 5000);

    return () => clearInterval(timer);
  }, [refresh]);

  async function block(e) {
    e.preventDefault();

    if (busy) return;

    if (mode === "actual" && !confirmed) {
      setError("Please confirm actual enforcement.");
      return;
    }

    setBusy(true);
    setMessage("");
    setError("");

    try {
      const data = await api.blockIP(
        ip.trim(),
        reason.trim() || "Manual security response",
        Number(duration),
        mode,
        confirmed
      );

      setMessage(data.message);
      setIp("");
      setReason("");
      setConfirmed(false);

      await refresh();

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  async function unblock(id) {
    if (busy) return;

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const data = await api.unblockIP(id);

      setMessage(data.message);

      await refresh();

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  const inputStyle =
    "w-full bg-slate-950 border border-slate-700 rounded-lg px-4 py-3 outline-none focus:border-cyan-500";

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">

      <div className="flex items-center gap-3">
        <ShieldCheck size={30} className="text-cyan-400" />

        <div>
          <h2 className="text-xl font-bold">
            Manual IP Management
          </h2>

          <p className="text-sm text-slate-400">
            Administrator-controlled firewall response
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          ["Actual Active Blocks", actualCount, "text-red-400"],
          ["Simulated Blocks", simulatedCount, "text-yellow-400"],
          ["Recent Records", blocks.length, "text-cyan-400"],
        ].map(([label, value, color]) => (
          <div
            key={label}
            className="bg-slate-950 border border-slate-800 rounded-lg p-4"
          >
            <p className="text-sm text-slate-400">
              {label}
            </p>

            <p className={`text-3xl font-bold mt-2 ${color}`}>
              {value}
            </p>
          </div>
        ))}
      </div>

      <form onSubmit={block} className="space-y-4">

        <div>
          <label className="text-sm text-slate-400">
            Enforcement Mode
          </label>

          <select
            value={mode}
            onChange={e => {
              setMode(e.target.value);
              setConfirmed(false);
            }}
            className={inputStyle}
          >
            <option value="simulation">
              Simulation / Dry Run
            </option>

            <option
              value="actual"
              disabled={!actualEnabled}
            >
              Actual Blocking (Lab Only)
            </option>
          </select>
        </div>

        <div className="grid md:grid-cols-2 gap-4">

          <div>
            <label className="text-sm text-slate-400">
              IP Address
            </label>

            <input
              value={ip}
              onChange={e => setIp(e.target.value)}
              placeholder="Enter IP address"
              required
              maxLength={64}
              className={inputStyle}
            />
          </div>

          <div>
            <label className="text-sm text-slate-400">
              Block Duration
            </label>

            <select
              value={duration}
              onChange={e => setDuration(Number(e.target.value))}
              className={inputStyle}
            >
              <option value={60}>1 Minute</option>
              <option value={300}>5 Minutes</option>
              <option value={600}>10 Minutes</option>
              <option value={1800}>30 Minutes</option>
              <option value={3600}>1 Hour</option>
              <option value={86400}>24 Hours</option>
              <option value={0}>Permanent</option>
            </select>
          </div>
        </div>

        <div>
          <label className="text-sm text-slate-400">
            Reason
          </label>

          <input
            value={reason}
            onChange={e => setReason(e.target.value)}
            placeholder="Reason for blocking"
            maxLength={250}
            className={inputStyle}
          />
        </div>

        {mode === "actual" && (
          <div className="bg-red-500/10 border border-red-500/30 rounded-lg p-4 space-y-3">

            <div className="flex gap-2 text-red-400">
              <AlertTriangle size={20} />
              Actual Windows Firewall modification
            </div>

            <p className="text-sm text-slate-400">
              Actual enforcement is restricted to
              documentation IP addresses.
            </p>

            <label className="flex items-center gap-3 text-sm">
              <input
                type="checkbox"
                checked={confirmed}
                onChange={e => setConfirmed(e.target.checked)}
                required
              />

              I confirm actual lab blocking.
            </label>

          </div>
        )}

        <button
          type="submit"
          disabled={
            busy ||
            (mode === "actual" &&
              (!confirmed || !actualEnabled))
          }
          className="flex items-center gap-2 bg-red-600 hover:bg-red-500 text-white px-5 py-3 rounded-lg disabled:opacity-50"
        >
          <Ban size={18} />

          {busy
            ? "Processing..."
            : mode === "actual"
              ? "Block IP Address"
              : "Simulate IP Block"}
        </button>

      </form>

      {message && (
        <div className="bg-green-500/10 text-green-400 rounded-lg p-3">
          {message}
        </div>
      )}

      {error && (
        <div className="bg-red-500/10 text-red-400 rounded-lg p-3">
          {error}
        </div>
      )}

      <h3 className="font-semibold text-cyan-400">
        Manual Block Registry
      </h3>

      <div className="overflow-auto">

        <table className="w-full text-sm text-left whitespace-nowrap">

          <thead className="text-slate-400">
            <tr>
              {[
                "IP Address",
                "Mode",
                "Reason",
                "Created By",
                "Expires",
                "Status",
                "Action",
              ].map(h => (
                <th key={h} className="p-3">{h}</th>
              ))}
            </tr>
          </thead>

          <tbody>
            {blocks.map(item => (

              <tr
                key={item.id}
                className="border-t border-slate-800"
              >
                <td
                  className="p-3 text-cyan-400"
                  title={item.rule_name || ""}
                >
                  {item.ip}
                </td>

                <td className={`p-3 ${
                  item.mode === "actual"
                    ? "text-red-400"
                    : "text-yellow-400"
                }`}>
                  {item.mode.toUpperCase()}
                </td>

                <td className="p-3">
                  {item.reason}
                </td>

                <td className="p-3">
                  {item.created_by}
                </td>

                <td className="p-3 text-slate-400">
                  {item.expires_at
                    ? new Date(
                        item.expires_at * 1000
                      ).toLocaleString()
                    : "Permanent"}
                </td>

                <td className="p-3">
                  <span className={
                    item.last_error
                      ? "text-orange-400"
                      : item.status === "active"
                        ? "text-yellow-400"
                        : "text-slate-300"
                  }>
                    {item.status.toUpperCase()}
                  </span>

                  {item.last_error && (
                    <p
                      className="text-xs text-orange-400 max-w-[250px] whitespace-normal"
                    >
                      {item.last_error}
                    </p>
                  )}
                </td>

                <td className="p-3">
                  {[
                    "active",
                    "pending",
                    "expiring",
                    "unblocking",
                  ].includes(item.status) && (
                    <button
                      disabled={busy}
                      onClick={() => unblock(item.id)}
                      className="flex items-center gap-2 text-green-400 bg-green-500/10 px-3 py-2 rounded-lg disabled:opacity-50"
                    >
                      <Unlock size={15} />
                      Unblock
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>

        </table>

        {!blocks.length && (
          <p className="text-center text-slate-500 py-8">
            No manual block records
          </p>
        )}

      </div>

      <div className="text-xs text-slate-400 bg-slate-950 border border-slate-800 rounded-lg p-4">
        {actualEnabled
          ? "Actual lab enforcement enabled."
          : "Actual enforcement disabled. Simulation available."}

        {" "} Rule status is periodically reconciled by the backend.
      </div>

    </div>
  );
}
