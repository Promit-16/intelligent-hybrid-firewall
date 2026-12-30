import ManualBlock from "../components/ManualBlock";
import { useState } from "react";
import { Ban, Search } from "lucide-react";

const events = {
  blocked: {
    label: "Blocked",
    color: "text-red-400 bg-red-500/10",
  },
  auto_unblocked: {
    label: "Auto Unblocked",
    color: "text-green-400 bg-green-500/10",
  },
  would_block_dry_run: {
    label: "Simulated Block",
    color: "text-yellow-400 bg-yellow-500/10",
  },
  block_skipped_protected: {
    label: "Protected IP",
    color: "text-cyan-400 bg-cyan-500/10",
  },
  block_failed: {
    label: "Block Failed",
    color: "text-orange-400 bg-orange-500/10",
  },
  unblock_failed: {
    label: "Unblock Failed",
    color: "text-orange-400 bg-orange-500/10",
  },
  cleanup_unblocked: {
    label: "Cleanup",
    color: "text-green-400 bg-green-500/10",
  },
  cleanup_failed: {
    label: "Cleanup Failed",
    color: "text-orange-400 bg-orange-500/10",
  },
};

export default function BlockedIPs({ alerts = [] }) {
  const [search, setSearch] = useState("");
  const [filter, setFilter] = useState("all");

  const history = alerts.filter(a =>
    Object.hasOwn(events, a.event)
  );

  const filtered = history.filter(a =>
    (filter === "all" || a.event === filter) &&
    JSON.stringify(a).toLowerCase()
      .includes(search.toLowerCase())
  );

  const count = event =>
    history.filter(a => a.event === event).length;

  const cards = [
    ["Actual Block Events", "blocked", "text-red-400"],
    ["Auto Unblocked", "auto_unblocked", "text-green-400"],
    ["Simulated Blocks", "would_block_dry_run", "text-yellow-400"],
    ["Protected IP Events", "block_skipped_protected", "text-cyan-400"],
  ];

  return (
    <div className="space-y-6">
	<ManualBlock />
      <div className="flex items-center gap-3">
        <Ban size={30} className="text-red-400" />
        <div>
          <h2 className="text-2xl font-bold">
            Blocked IP Management
          </h2>
          <p className="text-sm text-slate-400">
            Automatic firewall response history
          </p>
        </div>
      </div>

      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">
        {cards.map(([label, event, color]) => (
          <div key={event} className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <p className="text-sm text-slate-400">{label}</p>
            <h3 className={`text-3xl font-bold mt-3 ${color}`}>
              {count(event)}
            </h3>
          </div>
        ))}
      </div>

      <div className="border border-slate-700 bg-slate-900 rounded-lg p-4 text-sm text-slate-400">
        Historical response events only. Current Windows
        Firewall rule status is not verified by this page.
      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

        <div className="flex flex-wrap gap-3 mb-5">
          <div className="flex items-center gap-2 bg-slate-800 px-3 rounded-lg flex-1">
            <Search size={18} className="text-slate-400" />
            <input
              value={search}
              onChange={e => setSearch(e.target.value)}
              placeholder="Search IP address or event..."
              className="bg-transparent outline-none py-3 w-full"
            />
          </div>

          <select
            value={filter}
            onChange={e => setFilter(e.target.value)}
            className="bg-slate-800 rounded-lg px-4 py-3"
          >
            <option value="all">All Events</option>
            {Object.entries(events).map(([key, value]) => (
              <option key={key} value={key}>
                {value.label}
              </option>
            ))}
          </select>
        </div>

        <div className="overflow-auto max-h-[650px]">
          <table className="w-full text-sm text-left whitespace-nowrap">
            <thead className="sticky top-0 bg-slate-900 text-slate-400">
              <tr>
                {[
                  "Timestamp", "Remote IP", "Response",
                  "Response Score", "Block Duration"
                ].map(h => (
                  <th key={h} className="p-3">{h}</th>
                ))}
              </tr>
            </thead>

            <tbody>
              {filtered.map((a, i) => (
                <tr key={i} className="border-t border-slate-800 hover:bg-slate-800/50">

                  <td className="p-3 text-slate-400">
                    {a.time || "-"}
                  </td>

                  <td className="p-3 text-cyan-400">
                    {a.remote_ip || "-"}
                  </td>

                  <td className="p-3">
                    <span className={`px-3 py-1 rounded ${events[a.event].color}`}>
                      {events[a.event].label}
                    </span>
                  </td>

                  <td className="p-3">
                    {typeof a.prob === "number"
                      ? `${(a.prob * 100).toFixed(1)}%`
                      : "-"}
                  </td>

                  <td className="p-3">
                    {a.seconds != null
                      ? `${a.seconds} seconds`
                      : "-"}
                  </td>

                </tr>
              ))}
            </tbody>
          </table>

          {!filtered.length && (
            <p className="text-center text-slate-500 py-10">
              No matching response events
            </p>
          )}
        </div>
      </div>
    </div>
  );
}
