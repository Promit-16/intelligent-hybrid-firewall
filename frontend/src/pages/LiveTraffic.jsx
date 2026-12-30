
import { useState } from "react";
import { Activity, Search } from "lucide-react";

export default function LiveTraffic({ packets = [] }) {
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("all");
  const [action, setAction] = useState("all");

  const filtered = packets.filter((p) => {
    const matchSearch = JSON.stringify(p)
      .toLowerCase()
      .includes(search.toLowerCase());

    return (
      matchSearch &&
      (protocol === "all" || p.proto === protocol) &&
      (action === "all" || p.action === action)
    );
  });

  const colors = {
    allow: "bg-green-500/10 text-green-400",
    block: "bg-red-500/10 text-red-400",
    log: "bg-yellow-500/10 text-yellow-400",
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <Activity className="text-cyan-400" size={30} />
        <div>
          <h2 className="text-2xl font-bold">
            Live Network Traffic
          </h2>
          <p className="text-sm text-slate-400">
            Automatically refreshed packet logs
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          ["Packet Records", packets.length, "text-cyan-400"],
          ["TCP", packets.filter(p => p.proto === "tcp").length, "text-blue-400"],
          ["UDP", packets.filter(p => p.proto === "udp").length, "text-purple-400"],
          ["Block Decisions", packets.filter(p => p.action === "block").length, "text-red-400"],
        ].map(([label, value, color]) => (
          <div key={label} className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <p className="text-sm text-slate-400">{label}</p>
            <h3 className={`text-3xl font-bold mt-3 ${color}`}>
              {value}
            </h3>
          </div>
        ))}
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex flex-wrap gap-3 mb-5">

          <div className="flex items-center gap-2 bg-slate-800 rounded-lg px-3 flex-1">
            <Search size={18} className="text-slate-400" />
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search IP, port or rule..."
              className="bg-transparent outline-none py-3 w-full"
            />
          </div>

          <select
            value={protocol}
            onChange={e => setProtocol(e.target.value)}
            className="bg-slate-800 rounded-lg px-4 py-3"
          >
            <option value="all">All Protocols</option>
            <option value="tcp">TCP</option>
            <option value="udp">UDP</option>
            <option value="icmp">ICMP</option>
          </select>

          <select
            value={action}
            onChange={e => setAction(e.target.value)}
            className="bg-slate-800 rounded-lg px-4 py-3"
          >
            <option value="all">All Actions</option>
            <option value="allow">Allow</option>
            <option value="block">Block</option>
            <option value="log">Log</option>
          </select>
        </div>

        <p className="text-xs text-slate-400 mb-4">
          Showing {filtered.length} of {packets.length} records
        </p>

        <div className="overflow-auto max-h-[650px]">
          <table className="w-full text-sm text-left whitespace-nowrap">
            <thead className="sticky top-0 bg-slate-900 text-slate-400">
              <tr>
                {[
                  "Time", "Source IP", "Destination IP",
                  "Protocol", "Source Port", "Dest. Port",
                  "Size", "Direction", "Action", "Rule"
                ].map(h => (
                  <th key={h} className="p-3">{h}</th>
                ))}
              </tr>
            </thead>

            <tbody>
              {filtered.map((p, i) => (
                <tr
                  key={i}
                  className="border-t border-slate-800 hover:bg-slate-800/50"
                >
                  <td className="p-3 text-slate-400">
                    {p.ts
                      ? new Date(p.ts * 1000).toLocaleString()
                      : "-"}
                  </td>
                  <td className="p-3 text-cyan-400">{p.src}</td>
                  <td className="p-3">{p.dst}</td>
                  <td className="p-3 uppercase">{p.proto}</td>
                  <td className="p-3">{p.sport ?? "-"}</td>
                  <td className="p-3">{p.dport ?? "-"}</td>
                  <td className="p-3">{p.len} B</td>
                  <td className="p-3 uppercase">{p.dir}</td>
                  <td className="p-3">
                    <span className={`px-2 py-1 rounded uppercase ${colors[p.action] || ""}`}>
                      {p.action}
                    </span>
                  </td>
                  <td className="p-3 text-slate-400">{p.rule}</td>
                </tr>
              ))}
            </tbody>
          </table>

          {!filtered.length && (
            <p className="text-center text-slate-500 py-10">
              No matching packet records
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
