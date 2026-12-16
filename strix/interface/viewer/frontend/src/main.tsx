import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import LoginView from "./components/web/LoginView";
import { fetchWebSession, SESSION_EXPIRED_EVENT, type WebSession } from "./data/serverSource";
import { setTrackingEnabled } from "./lib/cta";
import { ErrorBoundary } from "./components/web/ErrorBoundary";
import { WebModeContext } from "./lib/web-mode";
import "./index.css";

/**
 * Detects which server serves the SPA. The persistent `strix web` server
 * answers /api/web/session and requires a password login; the single-run
 * `strix view` viewer does not, and renders exactly as before.
 */
function Root() {
  const [session, setSession] = useState<WebSession | null>(null);
  const [unreachable, setUnreachable] = useState(false);

  useEffect(() => {
    let timer: number | undefined;
    let cancelled = false;
    const ask = () => {
      void fetchWebSession().then((found) => {
        if (cancelled) return;
        if (found) {
          setUnreachable(false);
          setSession(found);
        } else {
          // Down or restarting: keep asking instead of guessing which server it is.
          setUnreachable(true);
          timer = window.setTimeout(ask, 3000);
        }
      });
    };
    ask();
    const expired = () =>
      setSession((s) => (s && s.web ? { ...s, authenticated: false, username: null } : s));
    window.addEventListener(SESSION_EXPIRED_EVENT, expired);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      window.removeEventListener(SESSION_EXPIRED_EVENT, expired);
    };
  }, []);

  useEffect(() => {
    if (session?.web) {
      setTrackingEnabled(false);
      document.title = "Strega";
    }
  }, [session?.web]);

  if (!session) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-black text-[13px] text-[#777]">
        {unreachable ? "Waiting for the server… it may be restarting." : null}
      </div>
    );
  }
  if (session.web && !session.authenticated) {
    return (
      <LoginView
        onLoggedIn={(username) => setSession({ web: true, authenticated: true, username })}
      />
    );
  }
  return (
    <WebModeContext.Provider value={{ web: session.web, username: session.username }}>
      {/* Re-mount the app per login so no state survives a sign-out. */}
      <ErrorBoundary scope="app">
        <App key={session.username ?? "viewer"} />
      </ErrorBoundary>
    </WebModeContext.Provider>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <Root />
  </StrictMode>
);
