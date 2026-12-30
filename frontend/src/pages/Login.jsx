import { useEffect, useState } from "react";

import {
  ShieldCheck,
  Shield,
  LockKeyhole,
  User,
  Eye,
  EyeOff,
  ArrowRight,
  Activity,
  Brain,
  AlertCircle,
  LoaderCircle,
} from "lucide-react";

import { api } from "../services/api";

export default function Login({ onLogin, currentAdmin, onContinue }) {

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [registrationMode, setRegistrationMode] = useState(null);
  const [registering, setRegistering] = useState(false);
  const [confirmPassword, setConfirmPassword] = useState("");
  const [setupCode, setSetupCode] = useState("");
  const [approverUsername, setApproverUsername] = useState("");
  const [approverPassword, setApproverPassword] = useState("");
  const registrationAvailable =
    registrationMode === "first_admin" || registrationMode === "admin_approval";
  const [setupError, setSetupError] = useState(false);
  const [statusCheck, setStatusCheck] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    setSetupError(false);
    setRegistrationMode(null);
    api.setupStatus(controller.signal)
      .then(result => {
        if (!controller.signal.aborted) {
          if (result.registration_available === true &&
              ["first_admin", "admin_approval"].includes(result.mode)) {
            setRegistrationMode(result.mode);
          } else {
            setRegistrationMode("unavailable");
            setSetupError(true);
          }
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setRegistrationMode("unavailable");
          setSetupError(true);
        }
      });
    return () => controller.abort();
  }, [statusCheck]);

  function switchMode(next) {
    setRegistering(next);
    setUsername("");
    setPassword("");
    setConfirmPassword("");
    setSetupCode("");
    setApproverUsername("");
    setApproverPassword("");
    setShowPassword(false);
    setError("");
    setSuccess("");
  }

  async function handleSubmit(e) {
    e.preventDefault();

    if (loading) return;

    setError("");
    setSuccess("");

    if (registering) {
      if (!registrationAvailable) return;
      if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(username.trim())) {
        setError("Use only letters, numbers, underscores, dots or hyphens in the username.");
        return;
      }
      if (password.length < 12 || password !== confirmPassword) {
        setError("Use at least 12 characters and make sure both passwords match.");
        return;
      }
    }

    setLoading(true);

    try {
      if (registering) {
        const authorization = registrationMode === "first_admin"
          ? { mode: "first_admin", setup_code: setupCode.trim() }
          : {
              mode: "admin_approval",
              approver_username: approverUsername.trim(),
              approver_password: approverPassword,
            };
        const result = await api.register(
          username.trim(), password, confirmPassword, authorization
        );
        setRegistrationMode("admin_approval");
        switchMode(false);
        setUsername(result.username);
        setSuccess("Administrator account created. Please sign in.");
        return;
      }

      const result = await api.login(
        username.trim(),
        password
      );

      await onLogin(result);

    } catch (err) {
      if (registering) {
        setApproverPassword("");
        if (err.status === 409) {
          setSetupCode("");
          setStatusCheck(value => value + 1);
        }
      }
      setError(err.message);

    } finally {
      setLoading(false);
    }
  }

  const features = [
    {
      icon: Shield,
      title: "Intelligent Firewall",
      description: "Hybrid rule-based security engine",
    },
    {
      icon: Brain,
      title: "AI Threat Detection",
      description: "Random Forest and Isolation Forest",
    },
    {
      icon: Activity,
      title: "Real-time Monitoring",
      description: "Network traffic and security analytics",
    },
  ];

  return (
    <div className="min-h-screen bg-slate-950 text-slate-200 flex items-center justify-center p-6 relative overflow-hidden">

      <div className="absolute top-0 left-0 w-96 h-96 bg-cyan-500/10 blur-[120px] rounded-full pointer-events-none" />

      <div className="absolute bottom-0 right-0 w-96 h-96 bg-blue-600/10 blur-[120px] rounded-full pointer-events-none" />

      <div className="relative w-full max-w-6xl grid lg:grid-cols-2 gap-12 items-center">

        {/* Branding */}

        <div className="hidden lg:block space-y-8">

          <div className="w-20 h-20 bg-cyan-500/10 border border-cyan-500/30 rounded-2xl flex items-center justify-center">

            <ShieldCheck
              size={48}
              className="text-cyan-400"
            />

          </div>

          <div>

            <p className="text-cyan-400 text-sm tracking-widest uppercase mb-4">
              Security Operations Center
            </p>

            <h1 className="text-5xl font-bold leading-tight">
              Intelligent
              <span className="block text-cyan-400">
                Firewall System
              </span>
            </h1>

            <p className="text-slate-400 mt-5 leading-relaxed">
              An intelligent network security platform
              powered by machine learning and automated
              threat detection.
            </p>

          </div>

          <div className="space-y-4">

            {features.map(({ icon: Icon, title, description }) => (

              <div
                key={title}
                className="flex items-center gap-4 bg-slate-900/70 border border-slate-800 rounded-xl p-4"
              >

                <div className="bg-cyan-500/10 p-3 rounded-lg">
                  <Icon
                    size={24}
                    className="text-cyan-400"
                  />
                </div>

                <div>
                  <h3 className="font-semibold">
                    {title}
                  </h3>

                  <p className="text-sm text-slate-400 mt-1">
                    {description}
                  </p>
                </div>

              </div>

            ))}

          </div>

        </div>

        {/* Login Form */}

        <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-8 sm:p-10 shadow-2xl">

          <div className="flex justify-center mb-6">

            <div className="bg-cyan-500/10 border border-cyan-500/20 rounded-2xl p-4">

              <LockKeyhole
                size={36}
                className="text-cyan-400"
              />

            </div>

          </div>

          <div className="text-center mb-8">

            <h2 className="text-3xl font-bold">
              {registering ? "Create Administrator" : "Administrator Login"}
            </h2>

            <p className="text-slate-400 text-sm mt-3">
              {registering
                ? (registrationMode === "first_admin"
                    ? "Set up the first administrator for this installation"
                    : "Existing administrator approval required")
                : "Sign in to access the security dashboard"}
            </p>

          </div>

          {currentAdmin && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-cyan-500/20 bg-cyan-500/5 p-3">
              <div>
                <p className="text-sm text-cyan-300">Signed in as {currentAdmin}</p>
                <p className="text-xs text-slate-400 mt-1">Returning to this page does not sign you out.</p>
              </div>
              <button
                type="button"
                onClick={onContinue}
                disabled={loading}
                className="text-sm font-medium text-cyan-400 hover:underline disabled:opacity-50"
              >
                Return to Dashboard
              </button>
            </div>
          )}

          <div className="grid grid-cols-2 gap-2 bg-slate-950 p-1 rounded-xl mb-6 border border-slate-800">
              {[
                [false, "Sign In"],
                [true, "Register"],
              ].map(([mode, label]) => (
                <button
                  key={label}
                  type="button"
                  aria-pressed={registering === mode}
                  disabled={loading}
                  onClick={() => { if (mode !== registering) switchMode(mode); }}
                  className={`rounded-lg px-4 py-2 text-sm font-medium transition ${registering === mode
                    ? "bg-cyan-600/20 text-cyan-300"
                    : "text-slate-400 hover:text-white"}`}
                >
                  {label}
                </button>
              ))}
          </div>

          {registering && registrationMode === null && (
            <p role="status" className="mb-5 text-sm text-slate-400">
              Checking registration status...
            </p>
          )}

          {registering && setupError && (
            <div className="mb-5 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-300">
              Registration unavailable. Check the backend and retry. Existing accounts can still sign in.
              <button
                type="button"
                onClick={() => setStatusCheck(value => value + 1)}
                className="ml-2 underline"
              >
                Retry
              </button>
            </div>
          )}

          {success && (
            <div role="status" className="mb-5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-4 text-sm text-emerald-300">
              {success}
            </div>
          )}

          <form
            onSubmit={handleSubmit}
            className="space-y-5"
          >

            <div>

              <label
                htmlFor="username"
                className="text-sm font-medium"
              >
                {registering ? "New Username" : "Username"}
              </label>

              <div className="flex items-center gap-3 bg-slate-950 border border-slate-700 rounded-xl px-4 mt-2 focus-within:border-cyan-500">

                <User
                  size={20}
                  className="text-slate-500"
                />

                <input
                  id="username"
                  value={username}
                  onChange={e => setUsername(e.target.value)}
                  placeholder="Enter admin username"
                  autoComplete="username"
                  maxLength={64}
                  required
                  disabled={loading}
                  className="w-full bg-transparent py-4 outline-none"
                />

              </div>

            </div>

            <div>

              <label
                htmlFor="password"
                className="text-sm font-medium"
              >
                {registering ? "New Password" : "Password"}
              </label>

              <div className="flex items-center gap-3 bg-slate-950 border border-slate-700 rounded-xl px-4 mt-2 focus-within:border-cyan-500">

                <LockKeyhole
                  size={20}
                  className="text-slate-500"
                />

                <input
                  id="password"
                  type={showPassword ? "text" : "password"}
                  value={password}
                  onChange={e => setPassword(e.target.value)}
                  placeholder={registering ? "At least 12 characters" : "Enter your password"}
                  autoComplete={registering ? "new-password" : "current-password"}
                  minLength={registering ? 12 : 1}
                  maxLength={256}
                  required
                  disabled={loading}
                  className="w-full bg-transparent py-4 outline-none"
                />

                <button
                  type="button"
                  aria-label={showPassword ? "Hide password" : "Show password"}
                  onClick={() => setShowPassword(!showPassword)}
                  className="text-slate-400 hover:text-cyan-400"
                >

                  {showPassword
                    ? <EyeOff size={20} />
                    : <Eye size={20} />}

                </button>

              </div>

            </div>

            {registering && (
              <>
                <div>
                  <label htmlFor="confirmPassword" className="text-sm font-medium">
                    Confirm Password
                  </label>
                  <input
                    id="confirmPassword"
                    type={showPassword ? "text" : "password"}
                    value={confirmPassword}
                    onChange={e => setConfirmPassword(e.target.value)}
                    autoComplete="new-password"
                    minLength={12}
                    maxLength={256}
                    required
                    disabled={loading}
                    placeholder="Re-enter your password"
                    className="mt-2 w-full bg-slate-950 border border-slate-700 rounded-xl px-4 py-4 outline-none focus:border-cyan-500"
                  />
                </div>
                {registrationMode === "first_admin" && (
                <div>
                  <label htmlFor="setupCode" className="text-sm font-medium">
                    One-time Setup Code
                  </label>
                  <input
                    id="setupCode"
                    type="password"
                    value={setupCode}
                    onChange={e => setSetupCode(e.target.value)}
                    autoComplete="off"
                    maxLength={128}
                    required
                    disabled={loading}
                    placeholder="Code from IFW backend console"
                    className="mt-2 w-full bg-slate-950 border border-slate-700 rounded-xl px-4 py-4 outline-none focus:border-cyan-500"
                  />
                  <p className="mt-2 text-xs text-slate-400">
                    Find the first-administrator setup code in the backend terminal.
                    Later registrations require an existing administrator’s approval.
                  </p>
                </div>
                )}

                {registrationMode === "admin_approval" && (
                  <fieldset className="space-y-3 rounded-xl border border-cyan-500/25 bg-cyan-500/5 p-4">
                    <legend className="px-1 font-medium text-cyan-300 text-sm">
                      Administrator Approval
                    </legend>
                    <p className="text-xs text-slate-400 leading-relaxed">
                      An existing administrator must personally authorize this new account.
                      The new account will have full administrator permissions.
                    </p>
                    <div>
                      <label htmlFor="approverUsername" className="text-sm font-medium">
                        Existing Administrator Username
                      </label>
                      <input
                        id="approverUsername"
                        value={approverUsername}
                        onChange={e => setApproverUsername(e.target.value)}
                        autoComplete="off"
                        maxLength={64}
                        required
                        disabled={loading}
                        placeholder="Approving administrator"
                        className="mt-2 w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-3 outline-none focus:border-cyan-500"
                      />
                    </div>
                    <div>
                      <label htmlFor="approverPassword" className="text-sm font-medium">
                        Existing Administrator Password
                      </label>
                      <input
                        id="approverPassword"
                        type="password"
                        value={approverPassword}
                        onChange={e => setApproverPassword(e.target.value)}
                        autoComplete="off"
                        maxLength={256}
                        required
                        disabled={loading}
                        placeholder="Enter password to approve"
                        className="mt-2 w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-3 outline-none focus:border-cyan-500"
                      />
                    </div>
                  </fieldset>
                )}
              </>
            )}

            {error && (

              <div
                role="alert"
                className="flex items-center gap-3 bg-red-500/10 border border-red-500/30 rounded-lg p-4 text-sm text-red-400"
              >

                <AlertCircle size={20} />

                {error}

              </div>

            )}

            <button
              type="submit"
              disabled={loading || (registering && !registrationAvailable)}
              className="w-full flex items-center justify-center gap-3 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white font-semibold py-4 rounded-xl transition"
            >

              {loading ? (

                <>
                  <LoaderCircle
                    size={20}
                    className="animate-spin"
                  />
                  {registering ? "Creating account..." : "Authenticating..."}
                </>

              ) : (

                <>
                  {registering ? "Create Administrator" : "Sign In"}
                  <ArrowRight size={20} />
                </>

              )}

            </button>

          </form>

          <div className="border-t border-slate-800 mt-8 pt-6 text-center">

            <p className="text-xs text-slate-500">
              Authorized administrators only
            </p>

            <p className="text-xs text-slate-600 mt-2">
              Intelligent Firewall System v1.0.0
            </p>

          </div>

        </div>

      </div>

    </div>
  );
}
