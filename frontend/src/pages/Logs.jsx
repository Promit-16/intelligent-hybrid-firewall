
import { useState, useMemo } from "react";
import {
  FileText,
  Search,
  Download,
  Activity,
  ShieldAlert,
  Filter,
} from "lucide-react";

function formatTime(value) {
  if (!value) return "-";

  const date = new Date(
    typeof value === "number" ? value * 1000 : value
  );

  return Number.isNaN(date.getTime())
    ? String(value)
    : date.toLocaleString();
}

function exportFile(records, format) {
  if (!records.length) return;

  let content;
  let type;

  if (format === "json") {
    content = JSON.stringify(records, null, 2);
    type = "application/json";
  } else {
    const keys = [...new Set(records.flatMap(Object.keys))];

    const escape = value => {
      let text = String(value ?? "");

      if (/^[=+\-@\t\r\n]/.test(text)) {
        text = "'" + text;
      }

      return `"${text.replace(/"/g, '""')}"`;
    };

    content = [
      keys.map(escape).join(","),
      ...records.map(record =>
        keys.map(key => escape(record[key])).join(",")
      ),
    ].join("\n");

    type = "text/csv;charset=utf-8";
  }

  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);

  const link = document.createElement("a");
  link.href = url;
  link.download = `firewall_logs_${Date.now()}.${format}`;
  link.click();

  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default function Logs({
  packets = [],
  alerts = [],
}) {
  const [tab, setTab] = useState("packets");
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");

  const records = tab === "packets" ? packets : alerts;

  const options = useMemo(() => {
    return [...new Set(
      records
        .map(r => tab === "packets" ? r.action : r.event)
        .filter(Boolean)
    )].sort();
  }, [records, tab]);

  const filtered = useMemo(() => {
    return records.filter(record => {
      const category = tab === "packets"
        ? record.action
        : record.event;

      const matchesFilter =
        filter === "all" || category === filter;

      const matchesSearch = JSON.stringify(record)
        .toLowerCase()
        .includes(search.toLowerCase().trim());

      return matchesFilter && matchesSearch;
    });
  }, [records, search, filter, tab]);

  const changeTab = value => {
    setTab(value);
    setFilter("all");
    setSearch("");
  };

  const actionColor = action => {
    if (action === "allow") return "text-green-400 bg-green-500/10";
    if (action === "block") return "text-red-400 bg-red-500/10";
    return "text-yellow-400 bg-yellow-500/10";
  };

  const buttonStyle =
    "flex items-center gap-2 px-4 py-2 rounded-lg border border-slate-700 hover:bg-slate-800 disabled:opacity-40";

  return (
    <div className="space-y-6">

      {/* Header */}

      <div className="flex items-center gap-3">
        <FileText size={32} className="text-cyan-400" />

        <div>
          <h2 className="text-2xl font-bold">
            System Logs
          </h2>

          <p className="text-sm text-slate-400">
            Inspect and export firewall activity
          </p>
        </div>
      </div>

      {/* Statistics */}

      <div className="grid md:grid-cols-3 gap-4">

        {[
          {
            label: "Packet Records",
            value: packets.length,
            color: "text-cyan-400",
          },
          {
            label: "Security Events",
            value: alerts.length,
            color: "text-red-400",
          },
          {
            label: "Matching Records",
            value: filtered.length,
            color: "text-green-400",
          },
        ].map(card => (
          <div
            key={card.label}
            className="bg-slate-900 border border-slate-800 rounded-xl p-5"
          >
            <p className="text-sm text-slate-400">
              {card.label}
            </p>

            <h3 className={`text-3xl font-bold mt-3 ${card.color}`}>
              {card.value}
            </h3>
          </div>
        ))}

      </div>

      {/* Log Type Tabs */}

      <div className="flex flex-wrap gap-3">

        <button
          onClick={() => changeTab("packets")}
          className={`flex items-center gap-2 px-4 py-3 rounded-lg ${
            tab === "packets"
              ? "bg-cyan-500/15 text-cyan-400"
              : "bg-slate-900 text-slate-400"
          }`}
        >
          <Activity size={18} />
          Firewall Logs
        </button>

        <button
          onClick={() => changeTab("alerts")}
          className={`flex items-center gap-2 px-4 py-3 rounded-lg ${
            tab === "alerts"
              ? "bg-red-500/15 text-red-400"
              : "bg-slate-900 text-slate-400"
          }`}
        >
          <ShieldAlert size={18} />
          Security Event Logs
        </button>

      </div>

      {/* Search and Filters */}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">

        <div className="flex flex-wrap items-center gap-3">

          <div className="flex flex-1 min-w-[200px] items-center gap-3 bg-slate-950 border border-slate-700 rounded-lg px-3">

            <Search size={18} className="text-slate-400" />

            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search IP, port, protocol, event..."
              className="w-full bg-transparent py-3 outline-none text-sm"
            />

          </div>

          <div className="flex items-center gap-2">

            <Filter size={18} className="text-slate-400" />

            <select
              value={filter}
              onChange={e => setFilter(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-3 text-sm"
            >
              <option value="all">All Records</option>

              {options.map(option => (
                <option key={option} value={option}>
                  {option.replace(/_/g, " ").toUpperCase()}
                </option>
              ))}
            </select>

          </div>

          <button
            disabled={!filtered.length}
            onClick={() => exportFile(filtered, "csv")}
            className={`${buttonStyle} text-green-400`}
          >
            <Download size={17} />
            CSV
          </button>

          <button
            disabled={!filtered.length}
            onClick={() => exportFile(filtered, "json")}
            className={`${buttonStyle} text-cyan-400`}
          >
            <Download size={17} />
            JSON
          </button>

        </div>

        <p className="text-xs text-slate-400">
          Showing {filtered.length} of {records.length} available records
        </p>

        {/* Firewall Logs Table */}

        <div className="overflow-auto max-h-[600px]">

          <table className="w-full text-sm text-left whitespace-nowrap">

            <thead className="sticky top-0 bg-slate-900 text-slate-400">

              <tr>
                {(tab === "packets"
                  ? [
                      "Timestamp",
                      "Source IP",
                      "Destination IP",
                      "Protocol",
                      "Source Port",
                      "Destination Port",
                      "Direction",
                      "Action",
                      "Rule",
                    ]
                  : [
                      "Timestamp",
                      "Event",
                      "Remote IP",
                      "Probability",
                      "Details",
                    ]
                ).map(header => (
                  <th key={header} className="p-3">
                    {header}
                  </th>
                ))}
              </tr>

            </thead>

            <tbody>

              {filtered.map((record, index) => (
                <tr
                  key={index}
                  className="border-t border-slate-800 hover:bg-slate-800/50"
                >

                  <td className="p-3 text-slate-400">
                    {formatTime(record.ts ?? record.time)}
                  </td>

                  {tab === "packets" ? (
                    <>
                      <td className="p-3 text-cyan-400">
                        {record.src ?? "-"}
                      </td>

                      <td className="p-3">
                        {record.dst ?? "-"}
                      </td>

                      <td className="p-3 uppercase">
                        {record.proto ?? "-"}
                      </td>

                      <td className="p-3">
                        {record.sport ?? "-"}
                      </td>

                      <td className="p-3">
                        {record.dport ?? "-"}
                      </td>

                      <td className="p-3 uppercase">
                        {record.dir ?? "-"}
                      </td>

                      <td className="p-3">
                        <span className={`px-3 py-1 rounded ${actionColor(record.action)}`}>
                          {(record.action ?? "-").toUpperCase()}
                        </span>
                      </td>

                      <td className="p-3 text-slate-400">
                        {record.rule ?? "-"}
                      </td>
                    </>
                  ) : (
                    <>
                      <td className="p-3 text-orange-400">
                        {record.event ?? "-"}
                      </td>

                      <td className="p-3 text-cyan-400">
                        {record.remote_ip ?? "-"}
                      </td>

                      <td className="p-3">
                        {typeof record.prob === "number"
                          ? `${(record.prob * 100).toFixed(1)}%`
                          : "-"}
                      </td>

                      <td className="p-3">
                        <details>
                          <summary className="cursor-pointer text-cyan-400">
                            View details
                          </summary>

                          <pre className="text-xs text-slate-400 mt-2 whitespace-pre-wrap max-w-[400px]">
                            {JSON.stringify(record, null, 2)}
                          </pre>
                        </details>
                      </td>
                    </>
                  )}

                </tr>
              ))}

            </tbody>

          </table>

          {!filtered.length && (
            <p className="text-center text-slate-500 py-16">
              No matching log records found
            </p>
          )}

        </div>

      </div>

      <p className="text-xs text-slate-500">
        Logs include historical and synthetic test events.
        Block decisions do not necessarily indicate active
        Windows Firewall rules. Exports contain only the
        currently filtered records.
      </p>

    </div>
  );
}
