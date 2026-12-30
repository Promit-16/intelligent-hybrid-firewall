
import { useState } from "react";
import { ShieldAlert, Search } from "lucide-react";

const types = {
  syn_flood: "SYN Flood",
  udp_scan: "UDP Scan",
  slow_scan: "Slow TCP Scan",
  ml_alert: "ML Detected Threat",
};

export default function Threats({ alerts = [] }) {
  const [search, setSearch] = useState("");
  const [type, setType] = useState("all");

  const threats = alerts.filter(a =>
    Object.hasOwn(types, a.event)
  );

  const filtered = threats.filter(a =>
    (type === "all" || a.event === type) &&
    JSON.stringify(a).toLowerCase()
      .includes(search.toLowerCase())
  );

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <ShieldAlert size={30} className="text-red-400" />
        <div>
          <h2 className="text-2xl font-bold">
            Threat Monitoring
          </h2>
          <p className="text-sm text-slate-400">
            Rule-based and ML detection events
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
        {Object.entries(types).map(([key, label]) => (
          <div key={key} className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <p className="text-sm text-slate-400">{label}</p>
            <h3 className="text-3xl font-bold text-red-400 mt-3">
              {threats.filter(a => a.event === key).length}
            </h3>
          </div>
        ))}
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

        <div className="flex flex-wrap gap-3 mb-5">
          <div className="flex items-center gap-2 bg-slate-800 px-3 rounded-lg flex-1">
            <Search size={18} className="text-slate-400" />
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search threats or IP addresses..."
              className="bg-transparent outline-none w-full py-3"
            />
          </div>

          <select
            value={type}
            onChange={e => setType(e.target.value)}
            className="bg-slate-800 rounded-lg px-4 py-3"
          >
            <option value="all">All Threats</option>
            {Object.entries(types).map(([key, label]) => (
              <option key={key} value={key}>{label}</option>
            ))}
          </select>
        </div>

        <p className="text-xs text-slate-400 mb-4">
          {filtered.length} matching threat events
        </p>

        <div className="overflow-auto max-h-[650px]">
          <table className="w-full text-sm text-left whitespace-nowrap">
            <thead className="sticky top-0 bg-slate-900 text-slate-400">
              <tr>
                {[
                  "Timestamp", "Threat Type", "Remote IP",
                  "ML Confidence", "Anomaly", "Packets"
                ].map(h => (
                  <th key={h} className="p-3">{h}</th>
                ))}
              </tr>
            </thead>

            <tbody>
              {filtered.map((a, i) => (
                <tr key={i} className="border-t border-slate-800 hover:bg-slate-800/50">
                  <td className="p-3 text-slate-400">{a.time}</td>

                  <td className="p-3">
                    <span className="bg-red-500/10 text-red-400 px-3 py-1 rounded">
                      {types[a.event]}
                    </span>
                  </td>

                  <td className="p-3 text-cyan-400">
                    {a.remote_ip || "-"}
                  </td>

                  <td className="p-3">
                    {a.event === "ml_alert" && typeof a.prob === "number"
                      ? (
                        <div className="flex items-center gap-2">
                          <div className="w-20 h-2 bg-slate-800 rounded-full overflow-hidden">
                            <div
                              className="h-full bg-red-400"
                              style={{ width: `${Math.max(0, Math.min(100, a.prob * 100))}%` }}
                            />
                          </div>
                          {(a.prob * 100).toFixed(1)}%
                        </div>
                      )
                      : "-"}
                  </td>

                  <td className="p-3">
                    {a.iso_anomaly === true
                      ? <span className="text-orange-400">Detected</span>
                      : a.iso_anomaly === false
                        ? "No"
                        : "-"}
                  </td>

                  <td className="p-3">
                    {a.pkts ?? a.syn_in_window ?? "-"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          {!filtered.length && (
            <p className="text-center text-slate-500 py-10">
              No matching threats
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
