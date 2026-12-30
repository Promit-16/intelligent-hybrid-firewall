
import { useMemo } from "react";

import {
  BrainCircuit,
  ShieldAlert,
  Activity,
  TrendingUp,
  Target,
} from "lucide-react";

import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  Legend,
} from "recharts";

const tooltipStyle = {
  backgroundColor: "#0f172a",
  border: "1px solid #334155",
  borderRadius: "8px",
  color: "#e2e8f0",
};

export default function MLAnalytics({
  alerts = [],
  config = {},
}) {
  const mlAlerts = useMemo(
    () => alerts.filter(a => a.event === "ml_alert"),
    [alerts]
  );

  const scored = mlAlerts.filter(
    a => typeof a.prob === "number"
  );

  const total = mlAlerts.length;

  const average = scored.length
    ? scored.reduce((sum, a) => sum + a.prob, 0)
      / scored.length * 100
    : 0;

  const highest = scored.length
    ? Math.max(...scored.map(a => a.prob)) * 100
    : 0;

  const anomalies = mlAlerts.filter(
    a => a.iso_anomaly === true
  ).length;

  const nonAnomalies = mlAlerts.filter(
    a => a.iso_anomaly === false
  ).length;

  const unknownAnomalies =
    total - anomalies - nonAnomalies;

  const threshold =
    config.ml?.threshold ?? 0.8;

  const trendData = [...scored]
    .reverse()
    .slice(-30)
    .map((a, i) => ({
      index: i + 1,
      time: a.time,
      ip: a.remote_ip,
      probability: Number(
        (a.prob * 100).toFixed(2)
      ),
    }));

  const anomalyData = [
    {
      name: "Anomaly",
      value: anomalies,
      color: "#f87171",
    },
    {
      name: "Not Anomaly",
      value: nonAnomalies,
      color: "#4ade80",
    },
    {
      name: "Unknown",
      value: unknownAnomalies,
      color: "#64748b",
    },
  ].filter(a => a.value > 0);

  const ipCounts = {};

  mlAlerts.forEach(a => {
    const ip = a.remote_ip || "Unknown";

    ipCounts[ip] = (ipCounts[ip] || 0) + 1;
  });

  const topIPs = Object.entries(ipCounts)
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 5);

  const cards = [
    {
      label: "ML Detections",
      value: total,
      icon: BrainCircuit,
      color: "text-cyan-400",
      description: "Recent ML alert events",
    },
    {
      label: "Average Attack Probability",
      value: scored.length
        ? `${average.toFixed(1)}%`
        : "N/A",
      icon: Activity,
      color: "text-purple-400",
      description: "Random Forest prediction score",
    },
    {
      label: "Anomalies Detected",
      value: anomalies,
      icon: ShieldAlert,
      color: "text-red-400",
      description: "Isolation Forest detections",
    },
    {
      label: "Highest Probability",
      value: scored.length
        ? `${highest.toFixed(1)}%`
        : "N/A",
      icon: TrendingUp,
      color: "text-orange-400",
      description: "Maximum recorded attack score",
    },
  ];

  return (
    <div className="space-y-6">

      {/* Page Header */}

      <div className="flex items-center gap-3">
        <BrainCircuit
          size={32}
          className="text-purple-400"
        />

        <div>
          <h2 className="text-2xl font-bold">
            Machine Learning Analytics
          </h2>

          <p className="text-sm text-slate-400">
            Intelligent threat detection and anomaly analysis
          </p>
        </div>
      </div>

      {/* Statistics Cards */}

      <div className="grid grid-cols-2 xl:grid-cols-4 gap-4">

        {cards.map(card => {
          const Icon = card.icon;

          return (
            <div
              key={card.label}
              className="bg-slate-900 border border-slate-800 rounded-xl p-5"
            >
              <div className="flex items-center justify-between gap-2">

                <p className="text-sm text-slate-400">
                  {card.label}
                </p>

                <Icon
                  size={23}
                  className={card.color}
                />
              </div>

              <h3 className={`text-3xl font-bold mt-4 ${card.color}`}>
                {card.value}
              </h3>

              <p className="text-xs text-slate-500 mt-2">
                {card.description}
              </p>
            </div>
          );
        })}
      </div>

      {/* Model Configuration */}

      <div className="grid md:grid-cols-2 gap-4">

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

          <div className="flex items-center gap-3">
            <BrainCircuit
              className="text-cyan-400"
              size={25}
            />

            <h3 className="font-semibold">
              Random Forest Classifier
            </h3>
          </div>

          <p className="text-sm text-slate-400 mt-3">
            Supervised machine learning model for
            suspicious network traffic classification.
          </p>

          <div className="mt-4 flex items-center gap-2">
            <Target
              size={18}
              className="text-cyan-400"
            />

            <span className="text-sm">
              Configured Threshold:
            </span>

            <span className="text-cyan-400 font-bold">
              {(threshold * 100).toFixed(0)}%
            </span>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

          <div className="flex items-center gap-3">
            <Activity
              className="text-purple-400"
              size={25}
            />

            <h3 className="font-semibold">
              Isolation Forest
            </h3>
          </div>

          <p className="text-sm text-slate-400 mt-3">
            Unsupervised machine learning model for
            identifying unusual network behaviour.
          </p>

          <p className="text-sm text-purple-400 mt-4">
            Window: {config.ml?.window ?? 5} seconds
          </p>
        </div>
      </div>

      {/* Charts */}

      <div className="grid xl:grid-cols-3 gap-5">

        <div className="xl:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5">

          <h3 className="font-semibold mb-1">
            Attack Probability Trend
          </h3>

          <p className="text-xs text-slate-400 mb-5">
            Latest 30 scored ML alerts
          </p>

          {trendData.length ? (
            <ResponsiveContainer width="100%" height={300}>

              <AreaChart data={trendData}>

                <defs>
                  <linearGradient
                    id="attackGradient"
                    x1="0"
                    y1="0"
                    x2="0"
                    y2="1"
                  >
                    <stop
                      offset="5%"
                      stopColor="#f87171"
                      stopOpacity={0.5}
                    />

                    <stop
                      offset="95%"
                      stopColor="#f87171"
                      stopOpacity={0}
                    />
                  </linearGradient>
                </defs>

                <CartesianGrid
                  strokeDasharray="3 3"
                  stroke="#334155"
                />

                <XAxis
                  dataKey="index"
                  stroke="#94a3b8"
                />

                <YAxis
                  domain={[0, 100]}
                  stroke="#94a3b8"
                  unit="%"
                />

                <Tooltip
                  contentStyle={tooltipStyle}
                  formatter={value => [
                    `${value}%`,
                    "Attack Probability",
                  ]}
                  labelFormatter={(label, payload) =>
                    payload?.[0]?.payload?.time || label
                  }
                />

                <Area
                  type="monotone"
                  dataKey="probability"
                  stroke="#f87171"
                  strokeWidth={2}
                  fill="url(#attackGradient)"
                  dot={{ r: 3 }}
                />

              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <p className="text-center text-slate-500 py-24">
              No ML detection records available
            </p>
          )}
        </div>

        {/* Anomaly Distribution */}

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

          <h3 className="font-semibold mb-1">
            Anomaly Distribution
          </h3>

          <p className="text-xs text-slate-400 mb-5">
            Within recorded ML alerts
          </p>

          {anomalyData.length ? (
            <ResponsiveContainer width="100%" height={300}>

              <PieChart>

                <Pie
                  data={anomalyData}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={60}
                  outerRadius={90}
                  paddingAngle={3}
                >
                  {anomalyData.map(entry => (
                    <Cell
                      key={entry.name}
                      fill={entry.color}
                    />
                  ))}
                </Pie>

                <Tooltip contentStyle={tooltipStyle} />

                <Legend />

              </PieChart>

            </ResponsiveContainer>
          ) : (
            <p className="text-center text-slate-500 py-24">
              No anomaly data available
            </p>
          )}
        </div>
      </div>

      {/* Suspicious IP Chart */}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

        <h3 className="font-semibold mb-1">
          Most Frequently Detected IPs
        </h3>

        <p className="text-xs text-slate-400 mb-5">
          Top five IP addresses by ML alert count
        </p>

        {topIPs.length ? (
          <ResponsiveContainer width="100%" height={280}>

            <BarChart
              data={topIPs}
              layout="vertical"
            >

              <CartesianGrid
                strokeDasharray="3 3"
                stroke="#334155"
              />

              <XAxis
                type="number"
                stroke="#94a3b8"
                allowDecimals={false}
              />

              <YAxis
                type="category"
                dataKey="ip"
                stroke="#94a3b8"
                width={135}
              />

              <Tooltip contentStyle={tooltipStyle} />

              <Bar
                dataKey="count"
                name="ML Alerts"
                fill="#a78bfa"
                radius={[0, 6, 6, 0]}
              />

            </BarChart>
          </ResponsiveContainer>
        ) : (
          <p className="text-center text-slate-500 py-20">
            No suspicious IP records
          </p>
        )}
      </div>

      {/* Detection History */}

      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">

        <h3 className="font-semibold mb-5">
          ML Detection History
        </h3>

        <div className="overflow-auto max-h-[500px]">

          <table className="w-full text-sm text-left whitespace-nowrap">

            <thead className="sticky top-0 bg-slate-900 text-slate-400">

              <tr>
                {[
                  "Timestamp",
                  "Remote IP",
                  "Attack Probability",
                  "Anomaly",
                  "Packet Count",
                  "Unique SYN Ports",
                ].map(h => (
                  <th key={h} className="p-3">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>

            <tbody>

              {mlAlerts.map((a, i) => (

                <tr
                  key={i}
                  className="border-t border-slate-800 hover:bg-slate-800/50"
                >

                  <td className="p-3 text-slate-400">
                    {a.time || "-"}
                  </td>

                  <td className="p-3 text-cyan-400">
                    {a.remote_ip || "-"}
                  </td>

                  <td className="p-3 text-red-400 font-semibold">
                    {typeof a.prob === "number"
                      ? `${(a.prob * 100).toFixed(1)}%`
                      : "-"}
                  </td>

                  <td className="p-3">

                    {a.iso_anomaly === true ? (
                      <span className="bg-red-500/10 text-red-400 px-3 py-1 rounded">
                        Detected
                      </span>
                    ) : a.iso_anomaly === false ? (
                      <span className="text-green-400">
                        No
                      </span>
                    ) : "-"}

                  </td>

                  <td className="p-3">
                    {a.pkts ?? "-"}
                  </td>

                  <td className="p-3">
                    {a.syn_unique_ports ?? "-"}
                  </td>

                </tr>
              ))}
            </tbody>
          </table>

          {!mlAlerts.length && (
            <p className="text-center text-slate-500 py-10">
              No ML alerts recorded
            </p>
          )}

        </div>
      </div>

      <p className="text-xs text-slate-500">
        Analytics are calculated from available ML alert logs,
        including historical and synthetic test events.
        Prediction scores do not represent model accuracy.
      </p>

    </div>
  );
}
