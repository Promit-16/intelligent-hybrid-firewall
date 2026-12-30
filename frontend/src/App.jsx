import ThreatNotifications from "./components/ThreatNotifications";
import {
  useState,
  useEffect,
  useCallback,
  useRef,
} from "react";

import {
  BrowserRouter,
  Routes,
  Route,
  Navigate,
  useNavigate,
  useInRouterContext,
} from "react-router-dom";

import {
  ArrowLeft,
  LogOut,
  UserCircle,
  LoaderCircle,
} from "lucide-react";

import Sidebar from "./components/Sidebar";
import Navbar from "./components/Navbar";
import FirewallControl from "./components/FirewallControl";

import Overview from "./pages/Overview";
import LiveTraffic from "./pages/LiveTraffic";
import Threats from "./pages/Threats";
import BlockedIPs from "./pages/BlockedIPs";
import MLAnalytics from "./pages/MLAnalytics";
import Logs from "./pages/Logs";
import Settings from "./pages/Settings";
import Login from "./pages/Login";

import { api, auth } from "./services/api";


export default function App() {
  // Works whether the existing entry point already wraps App in a router or not.
  const insideRouter = useInRouterContext();
  return insideRouter
    ? <AppRoutes />
    : <BrowserRouter><AppRoutes /></BrowserRouter>;
}

function CheckingSession() {
  return (
    <div className="min-h-screen bg-slate-950 flex flex-col items-center justify-center gap-4 text-cyan-400">
      <LoaderCircle size={40} className="animate-spin" />
      <p>Verifying administrator session...</p>
    </div>
  );
}

function AppRoutes() {
  const navigate = useNavigate();
  const [admin, setAdmin] = useState(null);
  const [checking, setChecking] = useState(true);

  useEffect(() => {
    let cancelled = false;
    const initialToken = auth.getToken();

    async function verifySession() {
      try {
        if (initialToken) {
          const result = await api.me();
          if (!cancelled && auth.getToken() === initialToken) {
            setAdmin(result.username);
          }
        }
      } catch {
        if (!cancelled && auth.getToken() === initialToken) auth.clearToken();
      } finally {
        if (!cancelled) setChecking(false);
      }
    }

    function expireSession() {
      // API helpers only dispatch this for the active token.
      if (!auth.getToken()) setAdmin(null);
    }

    window.addEventListener("ifw-session-expired", expireSession);
    verifySession();
    return () => {
      cancelled = true;
      window.removeEventListener("ifw-session-expired", expireSession);
    };
  }, []);

  async function handleLogin(result) {
    const previous = auth.getToken();
    if (previous && previous !== result.access_token) {
      try {
        await api.logout(previous);
      } catch (err) {
        if (err.status !== 401) {
          // Do not silently replace an active session if its revocation failed.
          await api.logout(result.access_token).catch(() => {});
          throw new Error("Could not close the previous session. Please try again.");
        }
      }
    }
    auth.setToken(result.access_token);
    setAdmin(result.username);
    // Push instead of replace so the browser Back button returns to /login.
    navigate("/dashboard");
  }

  async function handleLogout() {
    const token = auth.getToken();
    try {
      if (token) await api.logout(token);
    } finally {
      if (auth.getToken() === token || !auth.getToken()) {
        auth.clearToken();
        setAdmin(null);
        navigate("/login", { replace: true });
      }
    }
  }

  if (checking) return <CheckingSession />;

  return (
    <Routes>
      <Route path="/" element={<Navigate to={admin ? "/dashboard" : "/login"} replace />} />
      <Route path="/login" element={
        <Login
          currentAdmin={admin}
          onLogin={handleLogin}
          onContinue={() => navigate("/dashboard")}
        />
      } />
      <Route path="/dashboard" element={
        admin && auth.getToken()
          ? <DashboardGate
              key={admin}
              admin={admin}
              onLogout={handleLogout}
              onBackToLogin={() => navigate("/login")}
            />
          : <Navigate to="/login" replace />
      } />
      <Route path="*" element={<Navigate to={admin ? "/dashboard" : "/login"} replace />} />
    </Routes>
  );
}

function DashboardGate({ admin, onLogout, onBackToLogin }) {
  const [verified, setVerified] = useState(false);
  const [failure, setFailure] = useState("");
  const [retry, setRetry] = useState(0);

  // Revalidate whenever the dashboard is entered, including browser Forward.
  useEffect(() => {
    let cancelled = false;
    const token = auth.getToken();
    setVerified(false);
    setFailure("");
    api.me()
      .then(result => {
        if (!cancelled && auth.getToken() === token) {
          if (result.username === admin) setVerified(true);
          else setFailure("Session changed. Please sign in again.");
        }
      })
      .catch(err => {
        if (!cancelled) setFailure(err.message || "Session verification failed.");
      });
    return () => { cancelled = true; };
  }, [admin, retry]);

  if (failure) {
    return (
      <div className="min-h-screen bg-slate-950 flex flex-col items-center justify-center gap-4 p-6 text-slate-200">
        <p role="alert" className="text-red-400">{failure}</p>
        <div className="flex gap-3">
          <button className="px-4 py-2 rounded-lg bg-slate-800" onClick={onBackToLogin}>Back to Login</button>
          <button className="px-4 py-2 rounded-lg bg-cyan-600" onClick={() => setRetry(n => n + 1)}>Retry</button>
        </div>
      </div>
    );
  }

  if (!verified) return <CheckingSession />;
  return <Dashboard admin={admin} onLogout={onLogout} onBackToLogin={onBackToLogin} />;
}


function Dashboard({ admin, onLogout, onBackToLogin }) {

  const [active, setActive] = useState("Overview");
  const [online, setOnline] = useState(false);
  const [packets, setPackets] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [config, setConfig] = useState({});
  const [error, setError] = useState("");
  const [updated, setUpdated] = useState(null);
  const [loggingOut, setLoggingOut] = useState(false);
  const [logoutError, setLogoutError] = useState("");

  const busy = useRef(false);

  const refresh = useCallback(async () => {

    if (busy.current) return;

    busy.current = true;

    try {

      const [
        health,
        packetData,
        alertData,
        settings,
      ] = await Promise.all([
        api.health(),
        api.packets(),
        api.alerts(),
        api.config(),
      ]);

      setOnline(health.api === "online");
      setPackets(packetData.packets || []);
      setAlerts(alertData.alerts || []);
      setConfig(settings || {});
      setUpdated(new Date());
      setError("");

    } catch (err) {

      setOnline(false);
      setError(err.message);

    } finally {

      busy.current = false;

    }

  }, []);

  useEffect(() => {

    refresh();

    const timer = setInterval(refresh, 5000);

    return () => clearInterval(timer);

  }, [refresh]);

  useEffect(() => {

    const timer = setInterval(() => {

      api.me().catch(() => {});

    }, 30000);

    return () => clearInterval(timer);

  }, []);

  async function logout() {

    if (loggingOut) return;

    setLoggingOut(true);
    setLogoutError("");

    try {
      await onLogout();
    } catch (err) {
      setLogoutError(err.message);
    } finally {
      setLoggingOut(false);
    }

  }

  function renderPage() {

    switch (active) {

      case "Overview":
        return (
          <div className="space-y-6">

            <FirewallControl />

            <Overview
              packets={packets}
              alerts={alerts}
            />

          </div>
        );

      case "Live Traffic":
        return <LiveTraffic packets={packets} />;

      case "Threats":
        return <Threats alerts={alerts} />;

      case "Blocked IPs":
        return <BlockedIPs alerts={alerts} />;

      case "ML Analytics":
        return (
          <MLAnalytics
            alerts={alerts}
            config={config}
          />
        );

      case "Logs":
        return (
          <Logs
            packets={packets}
            alerts={alerts}
            config={config}
          />
        );

      case "Settings":
        return <Settings config={config} />;

      default:
        return (
          <Overview
            packets={packets}
            alerts={alerts}
          />
        );

    }

  }

  return (

    <div className="flex min-h-screen bg-slate-950 text-slate-200">

      <Sidebar
        active={active}
        setActive={setActive}
      />

      <div className="flex-1 min-w-0">

        <Navbar
          active={active}
          online={online}
          config={config}
          refresh={refresh}
        />

        {/* Administrator Session Bar */}

        <div className="flex flex-wrap items-center justify-between gap-3 px-6 py-3 bg-slate-900 border-b border-slate-800">

          <div className="flex items-center gap-3">

            <UserCircle
              size={28}
              className="text-cyan-400"
            />

            <div>

              <p className="text-sm font-semibold">
                {admin}
              </p>

              <p className="text-xs text-slate-500">
                Administrator
              </p>

            </div>

            <span className="text-xs text-green-400 bg-green-500/10 px-3 py-1 rounded-full">
              Authenticated
            </span>

          </div>
        <ThreatNotifications
  alerts={alerts}
  updated={updated}
  online={online}
/>
          <button
            type="button"
            onClick={onBackToLogin}
            disabled={loggingOut}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800 text-slate-300 border border-slate-700 hover:bg-slate-700 disabled:opacity-50 transition"
          >
            <ArrowLeft size={17} />
            Back to Login
          </button>
          <button
            onClick={logout}
            disabled={loggingOut}
            className="flex items-center gap-2 px-4 py-2 rounded-lg bg-red-500/10 text-red-400 border border-red-500/20 hover:bg-red-500/20 disabled:opacity-50 transition"
          >

            <LogOut size={17} />

            {loggingOut ? "Signing out..." : "Logout"}

          </button>

        </div>

        <main className="p-6">

          {(error || logoutError) && (

            <div className="mb-5 bg-red-500/10 border border-red-500/30 text-red-400 rounded-lg p-4">

              Backend request failed: {error || logoutError}.
              Displayed records may be outdated.

            </div>

          )}

          <div className="text-xs text-slate-500 mb-5">

            Auto-refresh: 5 seconds

            {updated &&
              ` | Last updated: ${updated.toLocaleTimeString()}`}

          </div>

          {renderPage()}

        </main>

      </div>

    </div>

  );

}
