
import {
  ShieldCheck,
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Ban,
  BrainCircuit,
  FileText,
  Settings,
} from "lucide-react";

const menus = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Live Traffic", icon: Activity },
  { name: "Threats", icon: ShieldAlert },
  { name: "Blocked IPs", icon: Ban },
  { name: "ML Analytics", icon: BrainCircuit },
  { name: "Logs", icon: FileText },
  { name: "Settings", icon: Settings },
];

export default function Sidebar({ active, setActive }) {
  return (
    <aside className="w-64 min-h-screen bg-slate-950 border-r border-slate-800 p-5 flex flex-col shrink-0">

      <div className="flex items-center gap-3 mb-12">
        <ShieldCheck size={38} className="text-cyan-400" />

        <div>
          <h1 className="font-bold text-lg text-white">
            Intelligent Firewall
          </h1>

          <p className="text-xs text-slate-500">
            Security Operations
          </p>
        </div>
      </div>

      <p className="text-xs text-slate-500 mb-4">
        WORKSPACE
      </p>

      <nav className="space-y-2">
        {menus.map(({ name, icon: Icon }) => (
          <button
            key={name}
            onClick={() => setActive(name)}
            className={`w-full flex items-center gap-3 px-4 py-3 rounded-lg text-sm transition ${
              active === name
                ? "bg-cyan-500/10 text-cyan-400"
                : "text-slate-400 hover:bg-slate-800"
            }`}
          >
            <Icon size={19} />
            {name}
          </button>
        ))}
      </nav>

      <div className="mt-auto pt-10 text-xs text-slate-500">
        <p>Intelligent Firewall v1.0</p>
        <p className="mt-1">Hybrid Security Engine</p>
      </div>

    </aside>
  );
}
