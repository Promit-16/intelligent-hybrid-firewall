
import {
  Activity,
  ShieldAlert,
  ShieldCheck,
  Ban,
} from "lucide-react";

import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
} from "recharts";

import StatCard from "../components/StatCard";

export default function Overview({ packets, alerts }) {

  const actionOf = (packet) =>
    String(
      packet.action ??
      packet.decision?.action ??
      ""
    ).toLowerCase();

  const allowed = packets.filter(
    (p) => actionOf(p) === "allow"
  ).length;

  const blocked = packets.filter(
    (p) => actionOf(p) === "block"
  ).length;

  const logged = packets.filter(
    (p) => actionOf(p) === "log"
  ).length;

  const unknown =
    packets.length - allowed - blocked - logged;

  const threatTypes = [
    "syn_flood",
    "udp_scan",
    "slow_scan",
    "ml_alert",
  ];

  const threats = alerts.filter(
    (a) => threatTypes.includes(a.event)
  );

  const chartData = [
    { name: "Allowed", count: allowed },
    { name: "Blocked", count: blocked },
    { name: "Logged", count: logged },
    { name: "Other", count: unknown },
  ];

  return (
    <div className="space-y-6">

      <div>
        <h2 className="text-2xl font-bold text-white">
          Security Overview
        </h2>

        <p className="text-slate-400 text-sm mt-1">
          Monitoring recent firewall activity
        </p>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">

        <StatCard
          title="Packet Records"
          value={packets.length}
          icon={Activity}
          color="#38bdf8"
          subtitle="Recent records, up to 1000"
        />

        <StatCard
          title="Threat Alerts"
          value={threats.length}
          icon={ShieldAlert}
          color="#f87171"
          subtitle="Recent detection events"
        />

        <StatCard
          title="Block Decisions"
          value={blocked}
          icon={Ban}
          color="#fbbf24"
          subtitle="Includes simulated decisions"
        />

        <StatCard
          title="Allow Decisions"
          value={allowed}
          icon={ShieldCheck}
          color="#4ade80"
          subtitle="Recent allow decisions"
        />

      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

        <h3 className="font-semibold text-white mb-6">
          Packet Decision Distribution
        </h3>

        <ResponsiveContainer width="100%" height={280}>
          <BarChart data={chartData}>

            <CartesianGrid
              strokeDasharray="3 3"
              stroke="#334155"
            />

            <XAxis
              dataKey="name"
              stroke="#94a3b8"
            />

            <YAxis
              stroke="#94a3b8"
              allowDecimals={false}
            />

            <Tooltip
              contentStyle={{
                background: "#0f172a",
                border: "1px solid #334155",
                color: "#ffffff",
              }}
            />

            <Bar
              dataKey="count"
              fill="#38bdf8"
              radius={[5, 5, 0, 0]}
            />

          </BarChart>
        </ResponsiveContainer>

      </div>

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

        <h3 className="font-semibold text-white mb-5">
          Recent Threat Alerts
        </h3>

        <div className="overflow-x-auto">

          <table className="w-full text-sm text-left">

            <thead className="text-slate-400 border-b border-slate-800">
              <tr>
                <th className="py-3">Event</th>
                <th>Remote IP</th>
                <th>ML Score</th>
                <th>Timestamp</th>
              </tr>
            </thead>

            <tbody>

              {threats.slice(0, 10).map((alert, i) => (
                <tr
                  key={i}
                  className="border-b border-slate-800"
                >

                  <td className="py-4 text-red-400">
                    {String(alert.event)
                      .replaceAll("_", " ")
                      .toUpperCase()}
                  </td>

                  <td>{alert.remote_ip || "-"}</td>

                  <td className="text-cyan-400">
                    {typeof alert.prob === "number"
                      ? `${(alert.prob * 100).toFixed(1)}%`
                      : "-"}
                  </td>

                  <td className="text-slate-400">
                    {alert.time || "-"}
                  </td>

                </tr>
              ))}

            </tbody>

          </table>

          {threats.length === 0 && (
            <p className="text-slate-500 py-6 text-center">
              No recent threat alerts found
            </p>
          )}

        </div>

      </div>

    </div>
  );
}
