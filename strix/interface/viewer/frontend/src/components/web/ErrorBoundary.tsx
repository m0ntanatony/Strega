import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";

/**
 * A render error stays inside the part of the page that failed.
 *
 * Without one, any component throwing on data it did not expect blanks the
 * whole app. ``scope="page"`` wraps one view (it resets when ``resetKey``
 * changes, so moving to another page clears it); ``scope="app"`` is the last
 * line around everything.
 */
export class ErrorBoundary extends Component<
  { children: ReactNode; scope: "page" | "app"; resetKey?: string },
  { error: Error | null; key?: string }
> {
  state: { error: Error | null; key?: string } = { error: null, key: this.props.resetKey };

  static getDerivedStateFromError(error: Error) {
    return { error };
  }

  static getDerivedStateFromProps(
    props: { resetKey?: string },
    state: { error: Error | null; key?: string }
  ) {
    return props.resetKey !== state.key ? { error: null, key: props.resetKey } : null;
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("strix: render error", error, info.componentStack);
  }

  render() {
    const { error } = this.state;
    if (!error) return this.props.children;
    const page = this.props.scope === "page";
    return (
      <div
        role="alert"
        className={
          page
            ? "rounded-xl border border-[#3a1d1d] bg-[#140a0a] p-6"
            : "flex min-h-screen items-center justify-center bg-black p-6"
        }
      >
        <div className={page ? "" : "max-w-lg rounded-xl border border-[#3a1d1d] bg-[#140a0a] p-6"}>
          <div className="flex items-center gap-2 text-[14px] font-semibold text-[#fca5a5]">
            <AlertTriangle className="h-4 w-4" aria-hidden="true" />
            {page ? "This page hit an error" : "The app hit an error"}
          </div>
          <p className="mt-2 break-words font-mono text-[12px] text-[#d4a5a5]">
            {error.message || String(error)}
          </p>
          <p className="mt-2 text-[12px] text-[#999]">
            Nothing on the server was affected. Reloading usually clears it; if it comes
            back, the message above is what to report.
          </p>
          <div className="mt-4 flex gap-2">
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="rounded-lg border border-[#333] px-3 py-1.5 text-[12px] text-white hover:bg-white/[0.05]"
            >
              Reload
            </button>
            {page ? (
              <button
                type="button"
                onClick={() => this.setState({ error: null })}
                className="rounded-lg px-3 py-1.5 text-[12px] text-[#aaa] hover:text-white"
              >
                Try again
              </button>
            ) : (
              <a
                href="/?view=dashboard"
                className="rounded-lg px-3 py-1.5 text-[12px] text-[#aaa] hover:text-white"
              >
                Go to the Overview
              </a>
            )}
          </div>
        </div>
      </div>
    );
  }
}

export default ErrorBoundary;
