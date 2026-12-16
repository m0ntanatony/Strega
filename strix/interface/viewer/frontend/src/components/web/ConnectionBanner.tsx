import { useEffect, useState } from "react";
import { WifiOff } from "lucide-react";
import { CONNECTION_EVENT, connectionState } from "@/lib/connection";

/** A thin bar across the top while the server is not answering. */
export function ConnectionBanner() {
  const [state, setState] = useState(connectionState);
  useEffect(() => {
    const update = () => setState(connectionState());
    window.addEventListener(CONNECTION_EVENT, update);
    return () => window.removeEventListener(CONNECTION_EVENT, update);
  }, []);
  if (!state.down) return null;
  const at = state.since ? new Date(state.since).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : "";
  return (
    <div
      role="status"
      className="fixed inset-x-0 top-0 z-50 flex items-center justify-center gap-2 border-b border-[#4a3a12] bg-[#1f1808] px-4 py-1.5 text-[12px] text-[#facc15]"
    >
      <WifiOff className="h-3.5 w-3.5" aria-hidden="true" />
      Lost connection to the server{at ? ` at ${at}` : ""} — retrying. Scans keep running on the
      server; nothing is lost.
    </div>
  );
}

export default ConnectionBanner;
