import { useState, type FormEvent } from "react";
import { Loader2, Lock } from "lucide-react";
import { login } from "@/data/serverSource";

const ERRORS: Record<string, string> = {
  invalid_credentials: "Wrong username or password.",
  too_many_attempts: "Too many failed attempts. Wait a few minutes and try again.",
};

export default function LoginView({ onLoggedIn }: { onLoggedIn: (username: string) => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(null);
    const result = await login(username.trim(), password);
    setBusy(false);
    if (result.ok) {
      onLoggedIn(String(result.data.username ?? username));
    } else {
      setPassword("");
      setError(ERRORS[result.error] ?? "Could not sign in. Try again.");
    }
  };

  return (
    <div className="min-h-screen bg-black text-white flex items-center justify-center px-4">
      <form
        onSubmit={submit}
        className="animate-page-in w-full max-w-sm rounded-xl border border-[#222] bg-[rgba(255,255,255,0.02)] p-6 space-y-5"
      >
        <div className="flex items-center gap-2.5">
          <img src="./logo.png" alt="" className="w-10 h-8 object-cover" />
          <div>
            <h1 className="text-lg font-semibold">Strega</h1>
            <p className="text-xs text-[#666]">Sign in to the web console</p>
          </div>
        </div>
        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-[#aaa]">Username</span>
          <input
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            className="w-full rounded-lg border border-[#333] bg-black px-3 py-2 text-sm outline-none focus:border-[#666]"
          />
        </label>
        <label className="block space-y-1.5">
          <span className="text-xs font-medium text-[#aaa]">Password</span>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            autoFocus
            className="w-full rounded-lg border border-[#333] bg-black px-3 py-2 text-sm outline-none focus:border-[#666]"
          />
        </label>
        {error && <p className="text-sm text-red-400" role="alert">{error}</p>}
        <button
          type="submit"
          disabled={busy || !password}
          className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-white px-4 py-2 text-sm font-semibold text-black transition-opacity hover:opacity-90 disabled:opacity-50"
        >
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Lock className="h-4 w-4" />}
          Sign in
        </button>
      </form>
    </div>
  );
}
