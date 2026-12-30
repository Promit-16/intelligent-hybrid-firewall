
import { useState, useEffect } from "react";

import {
  Settings as SettingsIcon,
  BrainCircuit,
  Activity,
  Clock,
  ShieldCheck,
  Save,
  RotateCcw,
  Lock,
} from "lucide-react";

import RuleManager from "../components/RuleManager";
import { api } from "../services/api";

const groups = [
  {
    title: "Machine Learning",
    icon: BrainCircuit,
    fields: [
      ["threshold", "Attack Threshold (0–1)", 0.5, 1, 0.01],
      ["min_packets", "Minimum Packets", 1, 1000, 1],
      ["cooldown", "Alert Cooldown (sec)", 1, 3600, 1],
    ],
  },
  {
    title: "TCP Threat Detection",
    icon: Activity,
    fields: [
      ["syn_threshold", "SYN Threshold", 5, 100000, 1],
      ["syn_window", "SYN Window (sec)", 1, 60, 1],
      ["syn_ratio", "SYN Ratio (0–1)", 0.1, 1, 0.01],
      ["slow_ports", "Slow Scan Ports", 2, 65536, 1],
      ["slow_window", "Slow Scan Window (sec)", 10, 3600, 1],
    ],
  },
  {
    title: "UDP Threat Detection",
    icon: ShieldCheck,
    fields: [
      ["udp_ports", "Unique UDP Ports", 2, 65536, 1],
      ["udp_window", "UDP Window (sec)", 1, 3600, 1],
      ["udp_solicit_ttl", "Solicited Reply TTL (sec)", 1, 3600, 1],
    ],
  },
  {
    title: "Automatic Response",
    icon: Clock,
    fields: [
      ["block_seconds", "Block Duration (sec)", 10, 86400, 1],
      ["rate_cooldown", "Rate Detector Cooldown (sec)", 1, 3600, 1],
    ],
  },
];

export default function Settings() {

  const [tab, setTab] = useState("settings");
  const [config, setConfig] = useState({});
  const [values, setValues] = useState({});
  const [revision, setRevision] = useState("");

  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  async function loadSettings() {
    setBusy(true);
    setError("");
    setMessage("");

    try {
      const result = await api.getSettings();

      setConfig(result);
      setValues(result.values);
      setRevision(result.revision);
      setDirty(false);

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    loadSettings();
  }, []);

  function update(key, value) {
    setValues(old => ({
      ...old,
      [key]: value,
    }));

    setDirty(true);
  }

  async function saveSettings(e) {
    e.preventDefault();

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const numericValues = Object.fromEntries(
        Object.entries(values).map(
          ([key, value]) => [key, Number(value)]
        )
      );

      const result = await api.saveSettings(
        numericValues,
        revision
      );

      setConfig(result);
      setValues(result.values);
      setRevision(result.revision);
      setDirty(false);

      setMessage(
        `${result.message} Backup: ${result.backup}`
      );

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">

      <div className="flex items-center gap-3">
        <SettingsIcon size={32} className="text-cyan-400" />

        <div>
          <h1 className="text-2xl font-bold">
            Firewall Settings
          </h1>

          <p className="text-sm text-slate-400">
            Manage detection parameters and firewall policies
          </p>
        </div>
      </div>

      <div className="flex flex-wrap gap-3">

        {[
          ["settings", "General Settings"],
          ["rules", "Firewall Rules"],
        ].map(([key, label]) => (

          <button
            key={key}
            onClick={() => setTab(key)}
            className={`px-5 py-3 rounded-lg ${
              tab === key
                ? "bg-cyan-500/15 text-cyan-400"
                : "bg-slate-900 text-slate-400"
            }`}
          >
            {label}
          </button>

        ))}

      </div>

      {/* Keep mounted so unsaved drafts survive tab changes */}

      <div hidden={tab !== "rules"}>
        <RuleManager />
      </div>

      <div hidden={tab !== "settings"}>

        <form onSubmit={saveSettings} className="space-y-6">

          <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4">

            {[
              ["Operation Mode", config.mode?.toUpperCase()],
              ["Dry Run", config.dry_run === true ? "Enabled" : config.dry_run === false ? "Disabled" : "Unknown"],
              ["Default Policy", config.default_policy?.toUpperCase()],
              ["ML Window", config.window == null ? "-" : `${config.window}s`],
            ].map(([label, value]) => (

              <div
                key={label}
                className="bg-slate-900 border border-slate-800 rounded-xl p-5"
              >
                <div className="flex justify-between gap-2">
                  <p className="text-sm text-slate-400">
                    {label}
                  </p>
                  <Lock size={15} className="text-slate-500" />
                </div>

                <p className="text-xl font-bold text-cyan-400 mt-3">
                  {value ?? "Unknown"}
                </p>
              </div>

            ))}

          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

            <h3 className="flex gap-2 items-center font-semibold text-cyan-400 mb-4">
              <Lock size={19} />
              Protected IP Networks
            </h3>

            <div className="flex flex-wrap gap-3">
              {(config.never_block || []).map(ip => (

                <span
                  key={ip}
                  className="bg-green-500/10 text-green-400 rounded-lg px-4 py-2"
                >
                  {ip}
                </span>

              ))}
            </div>

          </div>

          <div className="grid xl:grid-cols-2 gap-5">

            {groups.map(({ title, icon: Icon, fields }) => (

              <section
                key={title}
                className="bg-slate-900 border border-slate-800 rounded-xl p-5"
              >

                <div className="flex items-center gap-3 mb-5">

                  <Icon size={24} className="text-cyan-400" />

                  <h3 className="font-semibold">{title}</h3>

                </div>

                <div className="space-y-4">

                  {fields.map(([key, label, min, max, step]) => (

                    <label
                      key={key}
                      className="flex items-center justify-between gap-4"
                    >

                      <span className="text-sm text-slate-400">
                        {label}
                      </span>

                      <input
                        required
                        type="number"
                        min={min}
                        max={max}
                        step={step}
                        value={values[key] ?? ""}
                        onChange={e => update(key, e.target.value)}
                        className="w-28 bg-slate-950 border border-slate-700 rounded-lg p-3 text-right outline-none focus:border-cyan-500"
                      />

                    </label>

                  ))}

                </div>

              </section>

            ))}

          </div>

          <div className="flex flex-wrap gap-3">

            <button
              type="submit"
              disabled={busy || !dirty || !revision}
              className="flex items-center gap-2 bg-cyan-600 px-5 py-3 rounded-lg disabled:opacity-40"
            >
              <Save size={18} />
              Save Settings
            </button>

            <button
              type="button"
              disabled={busy}
              onClick={() => {
                if (!dirty || window.confirm("Discard unsaved settings?")) {
                  loadSettings();
                }
              }}
              className="flex items-center gap-2 bg-slate-800 px-5 py-3 rounded-lg"
            >
              <RotateCcw size={18} />
              Reload
            </button>

          </div>

          {message && (
            <div className="bg-green-500/10 text-green-400 p-4 rounded-lg">
              {message}
            </div>
          )}

          {error && (
            <div className="bg-red-500/10 text-red-400 p-4 rounded-lg">
              {error}
            </div>
          )}

          <p className="text-sm text-yellow-400">
            Stop the firewall engine before saving.
            Saved configuration takes effect on the next start.
          </p>

        </form>

      </div>

    </div>
  );
}
