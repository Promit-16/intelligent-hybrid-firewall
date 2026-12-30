
import { Shield, RefreshCw } from "lucide-react";

export default function Navbar({
  active,
  online,
  config,
  refresh,
}) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-4 px-6 py-5 border-b border-slate-800 bg-slate-900">

      <div>
        <h2 className="text-xl font-semibold text-white">
          {active}
        </h2>

        <p className="text-sm text-slate-400">
          Network Security Monitoring
        </p>
      </div>

      <div className="flex items-center gap-4">

        <div className="flex items-center gap-2 text-sm">
          <span
            className={`w-2.5 h-2.5 rounded-full ${
              online ? "bg-green-400" : "bg-red-500"
            }`}
          />

          {online ? "API Online" : "API Offline"}
        </div>

        <div className="flex items-center gap-2 bg-slate-800 px-3 py-2 rounded-lg text-sm text-cyan-400">
          <Shield size={16} />

          {config?.mode?.toUpperCase() || "UNKNOWN"}

          {config?.dry_run && " / DRY RUN"}
        </div>

        <button
          onClick={refresh}
          title="Refresh dashboard"
          className="p-2 rounded-lg bg-slate-800 hover:bg-slate-700"
        >
          <RefreshCw size={18} />
        </button>

      </div>

    </header>
  );
}
