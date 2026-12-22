/**
 * Microsoft Graph Sync Adapter (Premium Tier)
 * Implements SyncAdapter for Outlook/Microsoft 365 calendars
 *
 * Per D-48-08: Built now, but feature-flagged as Premium
 */

import type {
  CalendarEvent,
  CreateCalendarEventInput,
} from "@/lib/types/calendar-event";
import type {
  ExternalCalendar,
  DiscoveredCalendar,
  CalendarProvider,
  MicrosoftCalendarListItem,
} from "@/lib/types/external-calendar";
import type {
  SyncAdapter,
  SyncAdapterConfig,
  SyncDelta,
  RemoteEvent,
} from "./adapter-interface";
import { registerAdapter } from "./adapter-interface";

const MS_GRAPH_API = "https://graph.microsoft.com/v1.0";
const MS_GRAPH_ORIGIN = new URL(MS_GRAPH_API).origin;

function assertMsGraphUrl(url: string): string {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("Invalid Microsoft Graph sync URL");
  }
  if (parsed.protocol !== "https:" || parsed.origin !== MS_GRAPH_ORIGIN) {
    throw new Error("Refusing to send OAuth token to non-Microsoft Graph URL");
  }
  return parsed.toString();
}

class MicrosoftGraphAdapter implements SyncAdapter {
  readonly provider: CalendarProvider = "outlook";

  private accessToken: string | null = null;
  private externalCalendar: ExternalCalendar | null = null;

  async initialize(config: SyncAdapterConfig): Promise<void> {
    if (!config.accessToken) {
      throw new Error("Microsoft adapter requires OAuth accessToken in config");
    }

    this.accessToken = config.accessToken;
    this.externalCalendar = config.externalCalendar;

    // Validate token by making a simple API call
    const response = await fetch(`${MS_GRAPH_API}/me/calendars?$top=1`, {
      headers: { Authorization: `Bearer ${this.accessToken}` },
    });

    if (!response.ok) {
      throw new Error(`Microsoft Graph auth failed: ${response.status}`);
    }
  }

  async discoverCalendars(): Promise<DiscoveredCalendar[]> {
    if (!this.accessToken) {
      throw new Error("Adapter not initialized");
    }

    const items: MicrosoftCalendarListItem[] = [];
    let nextUrl: string | undefined = `${MS_GRAPH_API}/me/calendars`;
    while (nextUrl) {
      const response: Response = await fetch(assertMsGraphUrl(nextUrl), {
        headers: { Authorization: `Bearer ${this.accessToken}` },
      });

      if (!response.ok) {
        throw new Error(`Failed to list calendars: ${response.status}`);
      }

      const data = (await response.json()) as Record<string, unknown>;
      items.push(...((data.value as MicrosoftCalendarListItem[]) || []));
      nextUrl =
        typeof data["@odata.nextLink"] === "string"
          ? data["@odata.nextLink"]
          : undefined;
    }

    return items.map((cal) => ({
      url: cal.id, // MS Graph uses calendar ID
      displayName: cal.name,
      color: cal.color,
    }));
  }

  async fullSync(
    pastDays: number = 90,
    futureDays: number = 365,
  ): Promise<{
    events: RemoteEvent[];
    syncToken: string;
  }> {
    if (!this.accessToken || !this.externalCalendar?.remote_calendar_id) {
      throw new Error("Adapter not initialized or remote_calendar_id not set");
    }

    const calendarId = encodeURIComponent(
      this.externalCalendar.remote_calendar_id,
    );
    const startDateTime = new Date(
      Date.now() - pastDays * 24 * 60 * 60 * 1000,
    ).toISOString();
    const endDateTime = new Date(
      Date.now() + futureDays * 24 * 60 * 60 * 1000,
    ).toISOString();

    // Use calendarView for time-windowed query, following @odata.nextLink pages.
    const allEvents: Record<string, unknown>[] = [];
    let nextViewUrl: string | undefined =
      `${MS_GRAPH_API}/me/calendars/${calendarId}/calendarView?startDateTime=${encodeURIComponent(startDateTime)}&endDateTime=${encodeURIComponent(endDateTime)}&$top=250`;

    while (nextViewUrl) {
      const response: Response = await fetch(assertMsGraphUrl(nextViewUrl), {
        headers: {
          Authorization: `Bearer ${this.accessToken}`,
          Prefer: 'outlook.timezone="UTC"',
        },
      });

      if (!response.ok) {
        throw new Error(`Failed to fetch events: ${response.status}`);
      }

      const data = (await response.json()) as Record<string, unknown>;
      allEvents.push(...((data.value as Record<string, unknown>[]) || []));
      nextViewUrl =
        typeof data["@odata.nextLink"] === "string"
          ? data["@odata.nextLink"]
          : undefined;
    }

    // Drain events/delta pages to obtain final @odata.deltaLink for incremental sync.
    let deltaUrl: string | undefined =
      `${MS_GRAPH_API}/me/calendars/${calendarId}/events/delta?$select=id`;
    let deltaLink = "";
    while (deltaUrl) {
      const deltaResponse: Response = await fetch(assertMsGraphUrl(deltaUrl), {
        headers: { Authorization: `Bearer ${this.accessToken}` },
      });
      if (!deltaResponse.ok) break;
      const deltaData = (await deltaResponse.json()) as Record<string, unknown>;
      if (typeof deltaData["@odata.deltaLink"] === "string") {
        deltaLink = deltaData["@odata.deltaLink"];
        break;
      }
      deltaUrl =
        typeof deltaData["@odata.nextLink"] === "string"
          ? deltaData["@odata.nextLink"]
          : undefined;
    }

    return {
      events: allEvents.map((item) => ({
        remoteId: item.id as string,
        etag: (item["@odata.etag"] as string) || "",
        data: item,
        updatedAt: item.lastModifiedDateTime
          ? new Date(item.lastModifiedDateTime as string)
          : undefined,
      })),
      syncToken: deltaLink,
    };
  }

  async incrementalSync(syncToken: string): Promise<SyncDelta> {
    if (!this.accessToken) {
      throw new Error("Adapter not initialized");
    }

    const deleted: string[] = [];
    const updated: RemoteEvent[] = [];
    let nextUrl: string | undefined = syncToken;
    let newSyncToken = syncToken;

    while (nextUrl) {
      const safeUrl = assertMsGraphUrl(nextUrl);
      const response = await fetch(safeUrl, {
        headers: {
          Authorization: `Bearer ${this.accessToken}`,
          Prefer: 'outlook.timezone="UTC"',
        },
      });

      if (!response.ok) {
        if (response.status === 410) {
          throw new Error("SYNC_TOKEN_EXPIRED");
        }
        throw new Error(`Incremental sync failed: ${response.status}`);
      }

      const data = await response.json();
      const items = data.value || [];

      for (const item of items) {
        if (item["@removed"]) {
          deleted.push(item.id as string);
        } else {
          updated.push({
            remoteId: item.id as string,
            etag: (item["@odata.etag"] as string) || "",
            data: item,
            updatedAt: item.lastModifiedDateTime
              ? new Date(item.lastModifiedDateTime as string)
              : undefined,
          });
        }
      }

      if (typeof data["@odata.deltaLink"] === "string") {
        newSyncToken = data["@odata.deltaLink"];
        nextUrl = undefined;
      } else if (typeof data["@odata.nextLink"] === "string") {
        nextUrl = data["@odata.nextLink"];
      } else {
        nextUrl = undefined;
      }
    }

    return {
      created: [],
      updated,
      deleted,
      newSyncToken,
    };
  }

  async pushEvent(
    event: CalendarEvent,
  ): Promise<{ remoteId: string; etag: string }> {
    if (!this.accessToken || !this.externalCalendar?.remote_calendar_id) {
      throw new Error("Adapter not initialized or remote_calendar_id not set");
    }

    const calendarId = encodeURIComponent(
      this.externalCalendar.remote_calendar_id,
    );
    const msEvent = this.toMicrosoftEvent(event);

    const response = await fetch(
      `${MS_GRAPH_API}/me/calendars/${calendarId}/events`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${this.accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(msEvent),
      },
    );

    if (!response.ok) {
      throw new Error(`Failed to create event: ${response.status}`);
    }

    const created = await response.json();
    return { remoteId: created.id, etag: created["@odata.etag"] || "" };
  }

  async updateRemoteEvent(
    remoteId: string,
    event: CalendarEvent,
  ): Promise<{ etag: string }> {
    if (!this.accessToken) {
      throw new Error("Adapter not initialized");
    }

    const msEvent = this.toMicrosoftEvent(event);

    const response = await fetch(
      `${MS_GRAPH_API}/me/events/${encodeURIComponent(remoteId)}`,
      {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${this.accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(msEvent),
      },
    );

    if (!response.ok) {
      throw new Error(`Failed to update event: ${response.status}`);
    }

    const updated = await response.json();
    return { etag: updated["@odata.etag"] || "" };
  }

  async deleteRemoteEvent(remoteId: string): Promise<void> {
    if (!this.accessToken) {
      throw new Error("Adapter not initialized");
    }

    const response = await fetch(
      `${MS_GRAPH_API}/me/events/${encodeURIComponent(remoteId)}`,
      {
        method: "DELETE",
        headers: { Authorization: `Bearer ${this.accessToken}` },
      },
    );

    // 404/410 both mean already-absent — delete is idempotent (see google-adapter).
    if (!response.ok && response.status !== 404 && response.status !== 410) {
      throw new Error(`Failed to delete event: ${response.status}`);
    }
  }

  parseRemoteEvent(remote: RemoteEvent): CreateCalendarEventInput | null {
    if (typeof remote.data === "string") {
      console.warn("Microsoft adapter expects JSON object data, not string");
      return null;
    }

    const msEvent = remote.data as Record<string, unknown>;
    const start = msEvent.start as Record<string, string> | undefined;
    const end = msEvent.end as Record<string, string> | undefined;

    if (!start) {
      return null;
    }

    const allDay = (msEvent.isAllDay as boolean) || false;

    const ensureUtcSuffix = (dt: string) =>
      /(?:Z|[+-]\d{2}:\d{2})$/i.test(dt) ? dt : `${dt}Z`;

    return {
      title: (msEvent.subject as string) || "Untitled Event",
      description: msEvent.bodyPreview as string | undefined,
      location: (msEvent.location as Record<string, string>)?.displayName,
      start_time: ensureUtcSuffix(start.dateTime),
      end_time: end?.dateTime
        ? ensureUtcSuffix(end.dateTime)
        : ensureUtcSuffix(start.dateTime),
      all_day: allDay,
      metadata: {
        ms_event_id: msEvent.id,
        ms_etag: msEvent["@odata.etag"],
        ms_web_link: msEvent.webLink,
      },
    };
  }

  private toMicrosoftEvent(event: CalendarEvent): Record<string, unknown> {
    const msEvent: Record<string, unknown> = {
      subject: event.title,
      body: {
        contentType: "text",
        content: event.description ?? "",
      },
      location: { displayName: event.location ?? "" },
      isAllDay: event.all_day,
    };

    const stripOffset = (iso: string) =>
      iso.replace(/(?:Z|[+-]\d{2}:\d{2})$/i, "");

    if (event.all_day) {
      const startDay = event.start_time.slice(0, 10);
      const endDayRaw = event.end_time.slice(0, 10);
      const endDate = new Date(`${endDayRaw}T00:00:00Z`);
      // MS Graph requires exclusive midnight end >= start + 1 day for isAllDay: true.
      if (endDayRaw <= startDay || !event.end_time.includes("T00:00:00")) {
        endDate.setUTCDate(endDate.getUTCDate() + 1);
      }
      msEvent.start = { dateTime: `${startDay}T00:00:00`, timeZone: "UTC" };
      msEvent.end = {
        dateTime: `${endDate.toISOString().slice(0, 10)}T00:00:00`,
        timeZone: "UTC",
      };
    } else {
      msEvent.start = {
        dateTime: stripOffset(event.start_time),
        timeZone: "UTC",
      };
      msEvent.end = {
        dateTime: stripOffset(event.end_time),
        timeZone: "UTC",
      };
    }

    return msEvent;
  }
}

// Register Microsoft adapter (Premium tier)
registerAdapter("outlook", () => new MicrosoftGraphAdapter());
