
import { useState, useEffect } from "react";

import {
  Shield,
  Plus,
  Pencil,
  Trash2,
  Save,
  RotateCcw,
} from "lucide-react";

import { api } from "../services/api";

const emptyRule = {
  name: "",
  priority: 100,
  action: "log",
  direction: "in",
  protocol: "tcp",
  src_ip: "",
  dst_ip: "",
  src_port: "",
  dst_port: "",
};

const inputStyle =
  "w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-3 outline-none focus:border-cyan-500";

const display = value =>
  Array.isArray(value)
    ? value.join(", ")
    : value ?? "";

export default function RuleManager() {

  const [rules, setRules] = useState([]);
  const [revision, setRevision] = useState("");
  const [rule, setRule] = useState({ ...emptyRule });
  const [editing, setEditing] = useState(null);

  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  async function load() {
    setBusy(true);
    setError("");
    setMessage("");

    try {
      const data = await api.getRules();

      setRules(data.rules || []);
      setRevision(data.revision);
      setDirty(false);
      resetForm();

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    load();
  }, []);

  function resetForm() {
    setRule({ ...emptyRule });
    setEditing(null);
  }

  function update(key, value) {
    setRule(old => ({
      ...old,
      [key]: value,
    }));
  }

  function addOrUpdate(e) {
    e.preventDefault();

    setError("");
    setMessage("");

    const name = rule.name.trim();

    if (!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(name)) {
      setError("Enter a valid rule name.");
      return;
    }

    if (
      rules.some(
        (r, i) =>
          r.name.toLowerCase() === name.toLowerCase()
          && i !== editing
      )
    ) {
      setError("Rule name already exists.");
      return;
    }

    const next = {
      name,
      priority: Number(rule.priority),
      action: rule.action,
      direction: rule.direction,
      protocol: rule.protocol,
    };

    for (const key of ["src_ip", "dst_ip"]) {
      const value = display(rule[key]).trim();

      if (value && value.toLowerCase() !== "any") {
        next[key] = value
          .split(",")
          .map(x => x.trim())
          .filter(Boolean);
      }
    }

    for (const key of ["src_port", "dst_port"]) {
      const value = display(rule[key]).trim();

      if (value && value.toLowerCase() !== "any") {
        next[key] = value;
      }
    }

    if (editing === null) {
      setRules(old => [...old, next]);

    } else {
      setRules(old =>
        old.map((r, i) => i === editing ? next : r)
      );
    }

    setDirty(true);
    resetForm();
  }

  function editRule(index) {
    const item = rules[index];

    setEditing(index);

    setRule({
      ...emptyRule,
      ...item,
      src_ip: display(item.src_ip),
      dst_ip: display(item.dst_ip),
      src_port: display(item.src_port),
      dst_port: display(item.dst_port),
    });
  }

  function deleteRule(index) {

    if (
      !window.confirm(
        `Delete rule "${rules[index].name}" from draft?`
      )
    ) return;

    setRules(old =>
      old.filter((_, i) => i !== index)
    );

    setDirty(true);
    resetForm();
  }

  async function save() {

    setBusy(true);
    setError("");
    setMessage("");

    try {
      const data = await api.saveRules(
        rules,
        revision
      );

      setRules(data.rules);
      setRevision(data.revision);
      setDirty(false);

      setMessage(
        `${data.message} Backup: ${data.backup}`
      );

    } catch (err) {
      setError(err.message);

    } finally {
      setBusy(false);
    }
  }

  const ordered = rules
    .map((item, index) => ({ item, index }))
    .sort((a, b) =>
      a.item.priority - b.item.priority
    );

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">

      <div className="flex justify-between items-center flex-wrap gap-3">

        <div className="flex gap-3 items-center">
          <Shield size={28} className="text-cyan-400" />

          <div>
            <h2 className="text-xl font-bold">
              Firewall Rule Management
            </h2>

            <p className="text-sm text-slate-400">
              {rules.length} rules · First match wins
            </p>
          </div>
        </div>

        <div className="flex gap-2">

          <button
            disabled={busy}
            onClick={() => {
              if (!dirty || window.confirm("Discard unsaved rules?")) {
                load();
              }
            }}
            className="flex gap-2 items-center bg-slate-800 px-4 py-2 rounded-lg"
          >
            <RotateCcw size={17} />
            Reload
          </button>

          <button
            disabled={busy || !dirty || !revision}
            onClick={save}
            className="flex gap-2 items-center bg-cyan-600 px-4 py-2 rounded-lg disabled:opacity-40"
          >
            <Save size={17} />
            Save Rules
          </button>

        </div>
      </div>

      <form
        onSubmit={addOrUpdate}
        className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4"
      >

        <h3 className="font-semibold text-cyan-400">
          {editing === null ? "Create Rule" : "Edit Rule"}
        </h3>

        <div className="grid md:grid-cols-2 xl:grid-cols-3 gap-4">

          <label className="text-sm">
            Rule Name

            <input
              required
              value={rule.name}
              onChange={e => update("name", e.target.value)}
              placeholder="log-custom-service"
              className={inputStyle + " mt-2"}
            />
          </label>

          <label className="text-sm">
            Priority

            <input
              type="number"
              min="1"
              max="10000"
              required
              value={rule.priority}
              onChange={e => update("priority", e.target.value)}
              className={inputStyle + " mt-2"}
            />
          </label>

          {[
            ["action", "Action", ["allow", "block", "log"]],
            ["direction", "Direction", ["any", "in", "out"]],
            ["protocol", "Protocol", ["any", "tcp", "udp", "icmp"]],
          ].map(([key, label, values]) => (

            <label key={key} className="text-sm">
              {label}

              <select
                value={rule[key]}
                onChange={e => update(key, e.target.value)}
                className={inputStyle + " mt-2"}
              >
                {values.map(value => (
                  <option key={value} value={value}>
                    {value.toUpperCase()}
                  </option>
                ))}
              </select>
            </label>
          ))}

          {[
            ["src_ip", "Source IP / CIDR", "Any"],
            ["dst_ip", "Destination IP / CIDR", "Any"],
            ["src_port", "Source Port", "Any"],
            ["dst_port", "Destination Port", "8080 or 8000-8090"],
          ].map(([key, label, placeholder]) => (

            <label key={key} className="text-sm">

              {label}

              <input
                value={rule[key]}
                onChange={e => update(key, e.target.value)}
                placeholder={placeholder}
                className={inputStyle + " mt-2"}
              />
            </label>

          ))}

        </div>

        <div className="flex gap-3">

          <button
            type="submit"
            disabled={busy}
            className="flex items-center gap-2 bg-cyan-600 px-4 py-3 rounded-lg"
          >
            <Plus size={18} />
            {editing === null ? "Add Rule to Draft" : "Update Draft"}
          </button>

          {editing !== null && (
            <button
              type="button"
              onClick={resetForm}
              className="bg-slate-800 px-4 py-3 rounded-lg"
            >
              Cancel
            </button>
          )}

        </div>

      </form>

      {dirty && (
        <p className="text-sm text-yellow-400">
          Unsaved changes. Click Save Rules to apply to YAML.
        </p>
      )}

      {message && (
        <div className="bg-green-500/10 text-green-400 p-3 rounded-lg">
          {message}
        </div>
      )}

      {error && (
        <div className="bg-red-500/10 text-red-400 p-3 rounded-lg">
          {error}
        </div>
      )}

      <div className="overflow-auto">

        <table className="w-full text-left text-sm whitespace-nowrap">

          <thead className="text-slate-400">
            <tr>
              {[
                "Priority", "Rule Name", "Action",
                "Protocol", "Direction", "Source IP",
                "Destination IP", "Source Port",
                "Destination Port", "Manage"
              ].map(h => (
                <th key={h} className="p-3">{h}</th>
              ))}
            </tr>
          </thead>

          <tbody>
            {ordered.map(({ item, index }) => (

              <tr key={item.name} className="border-t border-slate-800">

                <td className="p-3">{item.priority}</td>
                <td className="p-3 text-cyan-400">{item.name}</td>

                <td className={`p-3 uppercase ${
                  item.action === "block"
                    ? "text-red-400"
                    : item.action === "allow"
                      ? "text-green-400"
                      : "text-yellow-400"
                }`}>
                  {item.action}
                </td>

                <td className="p-3 uppercase">{item.protocol || "any"}</td>
                <td className="p-3">{item.direction || "any"}</td>
                <td className="p-3">{display(item.src_ip) || "Any"}</td>
                <td className="p-3">{display(item.dst_ip) || "Any"}</td>
                <td className="p-3">{display(item.src_port) || "Any"}</td>
                <td className="p-3">{display(item.dst_port) || "Any"}</td>

                <td className="p-3">
                  {item.name === "allow-loopback" ? (
                    <span className="text-slate-500">Protected</span>
                  ) : (
                    <div className="flex gap-3">

                      <button
                        title="Edit rule"
                        onClick={() => editRule(index)}
                        disabled={busy}
                        className="text-cyan-400"
                      >
                        <Pencil size={18} />
                      </button>

                      <button
                        title="Delete rule"
                        onClick={() => deleteRule(index)}
                        disabled={busy}
                        className="text-red-400"
                      >
                        <Trash2 size={18} />
                      </button>

                    </div>
                  )}
                </td>

              </tr>
            ))}
          </tbody>

        </table>

      </div>

      <p className="text-xs text-slate-400">
        Lower priority numbers are evaluated first.
        Restart the firewall engine after saving rules.
      </p>

    </section>
  );
}
