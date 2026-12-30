import { useEffect, useRef, useState } from "react";
import { Bell, ShieldAlert, X, CheckCheck, Trash2, AlertTriangle } from "lucide-react";
import { notificationApi } from "../services/api";

function severityColor(severity) {
  if (severity === "critical") return "text-red-400";
  if (severity === "high") return "text-orange-400";
  if (severity === "low") return "text-emerald-400";
  if (severity === "medium") return "text-yellow-400";
  return "text-cyan-400";
}

export default function ThreatNotifications() {
  const [state, setState] = useState({
    notifications: [], unread: 0, latest_id: 0,
  });
  const [open, setOpen] = useState(false);
  const [toast, setToast] = useState(null);
  const [connected, setConnected] = useState(false);
  const [streamError, setStreamError] = useState("");
  const [actionError, setActionError] = useState("");
  const [busy, setBusy] = useState(false);
  const cursor = useRef(null);

  useEffect(() => {
    const controller = new AbortController();
    const signal = controller.signal;
    cursor.current = null;

    function onSnapshot(data) {
      if (signal.aborted) return;
      const prior = cursor.current;
      if (prior !== null && data.latest_id > prior) {
        const newest = data.notifications.find(item => item.id > prior);
        if (newest) setToast(newest);
      }
      cursor.current = data.latest_id;
      setState(data);
      setConnected(true);
      setStreamError("");
    }

    async function run() {
      while (!signal.aborted) {
        try {
          const again = await notificationApi.stream(signal, onSnapshot);
          if (!again || signal.aborted) break;
        } catch (err) {
          if (signal.aborted) break;
          setConnected(false);
          setStreamError(err.message || "Connection lost");
          await new Promise(resolve => setTimeout(resolve, 1500));
        }
      }
    }

    run();
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 6000);
    return () => clearTimeout(timer);
  }, [toast]);

  async function perform(action) {
    setBusy(true);
    setActionError("");
    try {
      if (action === "read") {
        await notificationApi.markAllRead(state.latest_id);
      } else {
        await notificationApi.clear(state.latest_id);
        setToast(null);
      }
      // The SSE stream supplies the authoritative updated snapshot.
    } catch (err) {
      setActionError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const { notifications, unread } = state;

  return (
    <div className="relative ml-auto">
      <button
        type="button"
        title="Threat notifications"
        aria-label={`Notifications, ${unread} unread`}
        aria-expanded={open}
        onClick={() => setOpen(old => !old)}
        className="relative bg-slate-800 hover:bg-slate-700 rounded-lg p-3 transition"
      >
        <Bell size={21} className="text-cyan-400" />
        {unread > 0 && (
          <span className="absolute -top-2 -right-2 min-w-6 h-6 flex items-center justify-center bg-red-600 text-white text-xs rounded-full px-1">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 top-14 w-[min(380px,85vw)] bg-slate-900 border border-slate-700 rounded-xl shadow-2xl z-50 overflow-hidden">
          <div className="flex items-center justify-between p-4 border-b border-slate-800">
            <div>
              <h3 className="font-semibold">Notifications</h3>
              <p className={`text-xs mt-1 ${connected ? "text-emerald-400" : "text-yellow-400"}`}>
                {connected ? "Live stream connected" : "Connecting / reconnecting"}
              </p>
            </div>
            <button title="Close notifications" onClick={() => setOpen(false)}>
              <X size={19} />
            </button>
          </div>
          {(streamError || actionError) && (
            <p role="alert" className="p-3 text-xs text-red-400">
              {actionError || streamError}
            </p>
          )}
          <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-slate-800">
            <button
              onClick={() => perform("read")}
              disabled={busy || !unread || !connected}
              className="flex items-center gap-2 text-xs text-cyan-400 disabled:opacity-40"
            >
              <CheckCheck size={16} /> Mark all as read
            </button>
            <button
              onClick={() => perform("clear")}
              disabled={busy || !notifications.length || !connected}
              className="flex items-center gap-2 text-xs text-red-400 disabled:opacity-40"
            >
              <Trash2 size={15} /> Clear
            </button>
          </div>
          <div className="max-h-[420px] overflow-y-auto">
            {!notifications.length && (
              <div className="text-center p-10 text-slate-500">
                <Bell size={35} className="mx-auto mb-4" />
                No visible threat notifications
              </div>
            )}
            {notifications.map(item => (
              <div key={item.id}
                className={`flex gap-3 p-4 border-b border-slate-800 ${item.read ? "bg-slate-900" : "bg-cyan-500/5"}`}>
                <ShieldAlert size={23} className={severityColor(item.severity) + " shrink-0"} />
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <p className="font-semibold text-sm">{item.title}</p>
                    {!item.read && <span className="w-2 h-2 rounded-full bg-cyan-400" />}
                  </div>
                  <p className="text-sm text-slate-400 mt-1">Remote IP: {item.ip}</p>
                  <p className={`text-xs mt-2 uppercase ${severityColor(item.severity)}`}>
                    {item.severity}{item.severity !== "info" && " severity"}
                  </p>
                  {typeof item.risk_score === "number" && (
                    <div className="mt-2">
                      <p className={`text-xs font-semibold ${severityColor(item.severity)}`}>
                        Priority score: {item.risk_score}/100
                      </p>
                      <div className="h-1.5 bg-slate-800 rounded-full mt-1 overflow-hidden" role="meter" aria-label="Heuristic priority score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={item.risk_score}>
                        <div className={`h-full bg-current rounded-full ${severityColor(item.severity)}`}
                          style={{ width: `${Math.max(0, Math.min(100, item.risk_score))}%` }}
                          aria-hidden="true" />
                      </div>
                      {typeof item.iso_anomaly === "boolean" && (
                        <p className="text-xs text-slate-400 mt-1">
                          Anomaly: {item.iso_anomaly ? "Detected" : "Not detected"}
                        </p>
                      )}
                    </div>
                  )}
                  {typeof item.probability === "number" && (
                    <p className="text-xs text-purple-400 mt-1">
                      Model score: {(item.probability * 100).toFixed(1)}%
                    </p>
                  )}
                  <p className="text-xs text-slate-500 mt-2">{item.time}</p>
                </div>
              </div>
            ))}
          </div>
          <p className="px-4 py-2 text-xs text-slate-500">
            Latest 100 visible · Priority and severity are heuristic
          </p>
        </div>
      )}

      {toast && (
        <div role="status" className="fixed bottom-6 right-6 w-[min(360px,85vw)] bg-slate-900 border border-slate-700 rounded-xl shadow-2xl p-4 z-50">
          <div className="flex items-start gap-3">
            <AlertTriangle size={25} className={severityColor(toast.severity)} />
            <div className="flex-1">
              <p className={`text-xs uppercase ${severityColor(toast.severity)}`}>
                {toast.severity === "info" ? "System notification" : `${toast.severity} severity alert`}
              </p>
              <h3 className="font-semibold mt-1">{toast.title}</h3>
              <p className="text-sm text-slate-400 mt-2">Remote IP: {toast.ip}</p>
              {typeof toast.risk_score === "number" && (
                <p className={`text-sm mt-1 font-semibold ${severityColor(toast.severity)}`}>
                  Priority score: {toast.risk_score}/100
                </p>
              )}
              <button onClick={() => { setOpen(true); setToast(null); }}
                className="text-xs text-cyan-400 mt-3">View Notifications</button>
            </div>
            <button title="Dismiss notification" onClick={() => setToast(null)} className="text-slate-400">
              <X size={18} />
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
