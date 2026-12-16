import { useCallback, useEffect, useState } from "react";
import { Bell, Check, Loader2, Send, Trash2 } from "lucide-react";
import {
  deleteNotifyChannel,
  fetchNotify,
  saveNotifyChannel,
  saveNotifySettings,
  testNotifyChannel,
  type NotifyEvent,
  type NotifyKind,
  type NotifySettings as Settings,
} from "@/data/serverSource";
import { cn, formatTimeAgo } from "@/lib/utils";
import { Card, Field, inputClass } from "@/components/web/LaunchScanView";

const KINDS: { id: NotifyKind; label: string; hint: string }[] = [
  { id: "telegram", label: "Telegram", hint: "A bot token from @BotFather, and the chat id it writes to." },
  { id: "ntfy", label: "ntfy", hint: "A topic URL, such as https://ntfy.sh/your-long-random-topic, or your own server." },
  { id: "discord", label: "Discord", hint: "A channel's webhook URL (Integrations → Webhooks)." },
  { id: "slack", label: "Slack", hint: "An incoming-webhook URL." },
  { id: "webhook", label: "Webhook", hint: "Any URL; it gets JSON: event, title, text, url, severity, at." },
];

const EVENTS: { id: NotifyEvent; label: string; hint: string }[] = [
  { id: "finding", label: "Findings", hint: "A reproduced high or critical, or one from an active scan" },
  { id: "attention", label: "Something broke", hint: "What lands under Needs you: failures, approvals, give-ups" },
  { id: "digest", label: "Daily digest", hint: "Once a day: runs, findings, what needs you" },
];

/** Settings → Notifications: the operator's own channels. */
export default function NotifySettings() {
  const [settings, setSettings] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState("");
  const [kind, setKind] = useState<NotifyKind>("telegram");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [token, setToken] = useState("");
  const [chat, setChat] = useState("");
  const [events, setEvents] = useState<NotifyEvent[]>(["finding", "attention"]);
  const [baseUrl, setBaseUrl] = useState("");
  const [hour, setHour] = useState(8);

  const adopt = useCallback((next: Settings) => {
    setSettings(next);
    setBaseUrl(next.base_url);
    setHour(next.digest_hour);
  }, []);

  useEffect(() => {
    fetchNotify()
      .then(adopt)
      .catch(() => setError("Could not load the notification settings."));
  }, [adopt]);

  const act = async (key: string, work: () => Promise<{ ok: true; settings: Settings } | { ok: false; error: string }>, done?: string) => {
    setBusy(key);
    setError(null);
    setNotice(null);
    const res = await work();
    setBusy("");
    if (!res.ok) {
      setError(res.error);
      // A failed test still changed the channel's last error: show it.
      fetchNotify().then(adopt).catch(() => undefined);
      return false;
    }
    adopt(res.settings);
    if (done) setNotice(done);
    return true;
  };

  const add = async () => {
    const ok = await act(
      "add",
      () =>
        saveNotifyChannel(
          kind === "telegram" ? { kind, name, token, chat_id: chat, events } : { kind, name, url, events }
        ),
      "Channel added. Send a test to check it."
    );
    if (ok) {
      setName("");
      setUrl("");
      setToken("");
      setChat("");
    }
  };

  const hint = KINDS.find((k) => k.id === kind)?.hint;

  return (
    <div className="space-y-6">
      <Card>
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            <Bell className="h-4 w-4 text-[#888]" /> Notifications
          </h2>
          <p className="mt-1 text-[13px] text-[#888]">
            The lab runs by itself; this is how it reaches you. Messages carry a title, a severity, the identifier and a
            link back here — never a finding's description, target or exploit.
          </p>
        </div>

        {settings === null ? (
          <p className="text-[13px] text-[#666]">{error ?? "Loading…"}</p>
        ) : settings.channels.length === 0 ? (
          <p className="text-[13px] text-[#666]">No channels yet.</p>
        ) : (
          <div className="divide-y divide-white/[0.06] rounded-lg border border-white/[0.08]">
            {settings.channels.map((channel) => (
              <div key={channel.id} className="flex flex-wrap items-center gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <p className="text-sm text-white">
                    {channel.name || KINDS.find((k) => k.id === channel.kind)?.label}
                    <span className="ml-2 text-[12px] text-[#666]">
                      {channel.kind} · {channel.target}
                      {channel.chat_id ? ` · chat ${channel.chat_id}` : ""}
                    </span>
                  </p>
                  <p className="text-[12px] text-[#777]">
                    {channel.events.map((e) => EVENTS.find((x) => x.id === e)?.label ?? e).join(", ")}
                    {channel.last_error ? (
                      <span className="text-[#f87171]"> · last send failed: {channel.last_error}</span>
                    ) : channel.last_sent_at ? (
                      <span> · last sent {formatTimeAgo(channel.last_sent_at)}</span>
                    ) : null}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={busy !== ""}
                  onClick={() => void act("test" + channel.id, () => testNotifyChannel(channel.id), "Test sent.")}
                  className="flex items-center gap-1.5 rounded-lg border border-white/20 px-3 py-1.5 text-[12px] text-white hover:bg-white/[0.06] disabled:opacity-40"
                >
                  {busy === "test" + channel.id ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}
                  Test
                </button>
                <button
                  type="button"
                  aria-label="Remove channel"
                  disabled={busy !== ""}
                  onClick={() => void act("del" + channel.id, () => deleteNotifyChannel(channel.id))}
                  className="rounded-lg p-1.5 text-[#777] hover:text-[#f87171] disabled:opacity-40"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        )}
        {notice && (
          <p className="flex items-center gap-1.5 text-[13px] text-[#34d399]">
            <Check className="h-4 w-4" /> {notice}
          </p>
        )}
        {error && settings !== null && <p className="text-[13px] text-[#f87171]">{error}</p>}
      </Card>

      <Card>
        <h3 className="text-sm font-semibold text-white">Add a channel</h3>
        <div className="flex flex-wrap gap-1.5">
          {KINDS.map((k) => (
            <button
              key={k.id}
              type="button"
              onClick={() => setKind(k.id)}
              className={cn(
                "rounded-lg border px-3 py-1.5 text-[13px]",
                kind === k.id ? "border-white/40 bg-white/[0.08] text-white" : "border-white/[0.08] text-[#999] hover:text-white"
              )}
            >
              {k.label}
            </button>
          ))}
        </div>
        {kind === "telegram" ? (
          <div className="grid gap-4 md:grid-cols-2">
            <Field label="Bot token" hint={hint}>
              <input className={inputClass} value={token} onChange={(e) => setToken(e.target.value)} placeholder="123456:ABC…" autoComplete="off" />
            </Field>
            <Field label="Chat id" hint="Message the bot, then read chat.id from /getUpdates.">
              <input className={inputClass} value={chat} onChange={(e) => setChat(e.target.value)} placeholder="123456789" />
            </Field>
          </div>
        ) : (
          <Field label="URL" hint={hint}>
            <input className={inputClass} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://…" autoComplete="off" />
          </Field>
        )}
        <Field label="Name (optional)">
          <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} placeholder="My phone" />
        </Field>
        <Field label="Tell me about">
          <div className="space-y-1.5">
            {EVENTS.map((e) => (
              <label key={e.id} className="flex cursor-pointer items-start gap-2.5 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-0.5 accent-[#34d399]"
                  checked={events.includes(e.id)}
                  onChange={(ev) =>
                    setEvents((prev) => (ev.target.checked ? [...prev, e.id] : prev.filter((x) => x !== e.id)))
                  }
                />
                <span>
                  <span className="text-white">{e.label}</span>
                  <span className="text-[#777]"> — {e.hint}</span>
                </span>
              </label>
            ))}
          </div>
        </Field>
        <button
          type="button"
          disabled={busy !== "" || events.length === 0}
          onClick={() => void add()}
          className="rounded-lg border border-white/20 px-4 py-2 text-sm text-white hover:bg-white/[0.06] disabled:opacity-40"
        >
          {busy === "add" ? "Adding…" : "Add channel"}
        </button>
      </Card>

      <Card>
        <h3 className="text-sm font-semibold text-white">Links and the digest</h3>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="This instance's address" hint="Put in messages as the link back. Leave empty for no links.">
            <input className={inputClass} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://lab.home.arpa" />
          </Field>
          <Field label="Digest hour" hint="Server's local time, 0–23.">
            <input
              type="number"
              min={0}
              max={23}
              className={inputClass}
              value={hour}
              onChange={(e) => setHour(Number(e.target.value))}
            />
          </Field>
        </div>
        <button
          type="button"
          disabled={busy !== ""}
          onClick={() => void act("settings", () => saveNotifySettings({ base_url: baseUrl, digest_hour: hour }), "Saved.")}
          className="rounded-lg border border-white/20 px-4 py-2 text-sm text-white hover:bg-white/[0.06] disabled:opacity-40"
        >
          Save
        </button>
      </Card>
    </div>
  );
}
