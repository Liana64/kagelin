use crate::db::{new_id, now_iso};
use chrono::{DateTime, Duration, NaiveDate, NaiveDateTime, TimeZone, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

fn parse_iso_or_ymd_utc(raw: &str) -> Option<DateTime<Utc>> {
    let raw = raw.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(ndt) = raw.parse::<NaiveDateTime>() {
        return Some(Utc.from_utc_datetime(&ndt));
    }
    if let Ok(d) = NaiveDate::parse_from_str(raw, "%Y-%m-%d") {
        return d
            .and_hms_opt(0, 0, 0)
            .map(|ndt| Utc.from_utc_datetime(&ndt));
    }
    None
}

fn is_future(raw: &str) -> bool {
    parse_iso_or_ymd_utc(raw).is_some_and(|t| t > Utc::now())
}

#[derive(Debug, Clone)]
pub struct NotificationPrefs {
    pub morning_briefing: bool,
    pub evening_plan: bool,
    pub due_date_alerts: bool,
    pub do_date_alerts: bool,
    pub timer_alerts: bool,
    pub habit_reminders: bool,
    pub event_reminders: bool,
    pub event_reminder_minutes: i64,
}

impl Default for NotificationPrefs {
    fn default() -> Self {
        Self {
            morning_briefing: true,
            evening_plan: true,
            due_date_alerts: true,
            do_date_alerts: true,
            timer_alerts: true,
            habit_reminders: true,
            event_reminders: true,
            event_reminder_minutes: 10,
        }
    }
}

pub fn parse_notification_prefs(raw: Option<&str>) -> NotificationPrefs {
    let mut prefs = NotificationPrefs::default();
    let Some(text) = raw else {
        return prefs;
    };
    let Ok(val) = serde_json::from_str::<Value>(text) else {
        return prefs;
    };
    let Some(n) = val.get("notifications").and_then(|v| v.as_object()) else {
        return prefs;
    };
    if let Some(v) = n.get("morning_briefing").and_then(|v| v.as_bool()) {
        prefs.morning_briefing = v;
    }
    if let Some(v) = n.get("evening_plan").and_then(|v| v.as_bool()) {
        prefs.evening_plan = v;
    }
    if let Some(v) = n.get("due_date_alerts").and_then(|v| v.as_bool()) {
        prefs.due_date_alerts = v;
    }
    if let Some(v) = n.get("do_date_alerts").and_then(|v| v.as_bool()) {
        prefs.do_date_alerts = v;
    }
    if let Some(v) = n.get("timer_alerts").and_then(|v| v.as_bool()) {
        prefs.timer_alerts = v;
    }
    if let Some(v) = n.get("habit_reminders").and_then(|v| v.as_bool()) {
        prefs.habit_reminders = v;
    }
    if let Some(v) = n.get("event_reminders").and_then(|v| v.as_bool()) {
        prefs.event_reminders = v;
    }
    if let Some(v) = n.get("event_reminder_minutes").and_then(|v| v.as_i64()) {
        prefs.event_reminder_minutes = v;
    }
    prefs
}

fn get_user_notification_prefs(conn: &Connection, user_id: &str) -> NotificationPrefs {
    let raw: Option<String> = conn
        .query_row(
            "SELECT settings FROM profiles WHERE id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()
        .ok()
        .flatten();
    parse_notification_prefs(raw.as_deref())
}

pub fn sync_task_notifications(
    conn: &Connection,
    user_id: &str,
    task_id: &str,
    content: &str,
    due_date: Option<&str>,
    do_date: Option<&str>,
    is_completed: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE notification_queue
         SET status = 'cancelled'
         WHERE user_id = ?1 AND reference_id = ?2 AND status = 'pending' AND type IN ('due_date', 'do_date')",
        params![user_id, task_id],
    )?;

    if is_completed {
        return Ok(());
    }

    let prefs = get_user_notification_prefs(conn, user_id);
    let now = now_iso();

    if let Some(due) = due_date.filter(|d| is_future(d)) {
        if prefs.due_date_alerts {
            let payload = json!({
                "title": "Task due",
                "body": content,
                "data": { "taskId": task_id, "reminderType": "due_date", "url": "/" },
            })
            .to_string();
            conn.execute(
                "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
                 VALUES (?1, ?2, ?3, 'due_date', ?4, 'pending', ?5, ?6)",
                params![new_id(), user_id, due, payload, task_id, now],
            )?;
        }
    }

    if let Some(do_dt) = do_date.filter(|d| is_future(d)) {
        if prefs.do_date_alerts {
            let payload = json!({
                "title": "Scheduled task",
                "body": content,
                "data": { "taskId": task_id, "reminderType": "do_date", "url": "/" },
            })
            .to_string();
            conn.execute(
                "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
                 VALUES (?1, ?2, ?3, 'do_date', ?4, 'pending', ?5, ?6)",
                params![new_id(), user_id, do_dt, payload, task_id, now],
            )?;
        }
    }

    Ok(())
}

pub fn cancel_task_notifications(
    conn: &Connection,
    user_id: &str,
    task_id: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE notification_queue
         SET status = 'cancelled'
         WHERE user_id = ?1 AND reference_id = ?2 AND status = 'pending' AND type IN ('due_date', 'do_date')",
        params![user_id, task_id],
    )?;
    Ok(())
}

pub fn sync_event_notifications(
    conn: &Connection,
    user_id: &str,
    event_id: &str,
    title: &str,
    start_time: &str,
    reminder_minutes: Option<i64>,
    recurrence_rule: Option<&str>,
    is_archived: bool,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE notification_queue
         SET status = 'cancelled'
         WHERE user_id = ?1 AND reference_id = ?2 AND status = 'pending' AND type = 'event_reminder'",
        params![user_id, event_id],
    )?;

    if is_archived || recurrence_rule.is_some_and(|r| !r.is_empty()) {
        return Ok(());
    }

    let prefs = get_user_notification_prefs(conn, user_id);
    if !prefs.event_reminders {
        return Ok(());
    }

    let lead_minutes = reminder_minutes.unwrap_or(prefs.event_reminder_minutes);
    if lead_minutes < 0 {
        return Ok(());
    }

    let Some(start_utc) = parse_iso_or_ymd_utc(start_time) else {
        return Ok(());
    };
    let remind_at = start_utc - Duration::minutes(lead_minutes);
    if remind_at <= Utc::now() {
        return Ok(());
    }
    let scheduled_at = remind_at.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();

    let payload = json!({
        "title": "Upcoming event",
        "body": title,
        "data": {
            "eventId": event_id,
            "reminderType": "event_reminder",
            "url": "/calendar",
        },
    })
    .to_string();

    conn.execute(
        "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
         VALUES (?1, ?2, ?3, 'event_reminder', ?4, 'pending', ?5, ?6)",
        params![new_id(), user_id, scheduled_at, payload, event_id, now_iso()],
    )?;
    Ok(())
}

pub fn cancel_event_notifications(
    conn: &Connection,
    user_id: &str,
    event_id: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE notification_queue
         SET status = 'cancelled'
         WHERE user_id = ?1 AND reference_id = ?2 AND status = 'pending' AND type = 'event_reminder'",
        params![user_id, event_id],
    )?;
    Ok(())
}

pub fn sync_timer_notifications(
    conn: &Connection,
    user_id: &str,
    is_running: bool,
    ends_at: Option<&str>,
    mode: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE notification_queue
         SET status = 'cancelled'
         WHERE user_id = ?1 AND status = 'pending' AND type = 'timer_end'",
        params![user_id],
    )?;

    let Some(end_ts) = ends_at else {
        return Ok(());
    };
    if !is_running {
        return Ok(());
    }

    let prefs = get_user_notification_prefs(conn, user_id);
    if !prefs.timer_alerts {
        return Ok(());
    }

    let label = if mode == "shortBreak" || mode == "longBreak" {
        "Break complete"
    } else {
        "Focus session complete"
    };

    let payload = json!({
        "title": label,
        "body": "Timer finished",
        "url": "/focus",
    })
    .to_string();

    conn.execute(
        "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
         VALUES (?1, ?2, ?3, 'timer_end', ?4, 'pending', NULL, ?5)",
        params![new_id(), user_id, end_ts, payload, now_iso()],
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnoozeOutcome {
    NotFound,
    Dropped,
    Snoozed,
}

impl SnoozeOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Dropped => "dropped",
            Self::Snoozed => "snoozed",
        }
    }
}

pub fn snooze_reminder(
    conn: &Connection,
    user_id: &str,
    reminder_type: &str,
    reference_id: &str,
    minutes: f64,
) -> rusqlite::Result<SnoozeOutcome> {
    let sent_row: Option<(String, String)> = conn
        .query_row(
            "SELECT payload, scheduled_at
             FROM notification_queue
             WHERE user_id = ?1 AND type = ?2 AND reference_id = ?3 AND status = 'sent'
             ORDER BY scheduled_at DESC
             LIMIT 1",
            params![user_id, reminder_type, reference_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let Some((raw_payload, sent_scheduled_at)) = sent_row else {
        return Ok(SnoozeOutcome::NotFound);
    };

    let prefs = get_user_notification_prefs(conn, user_id);
    let enabled = match reminder_type {
        "due_date" => prefs.due_date_alerts,
        "do_date" => prefs.do_date_alerts,
        _ => prefs.event_reminders,
    };
    if !enabled {
        return Ok(SnoozeOutcome::Dropped);
    }

    let safe_minutes = if minutes.is_finite() {
        minutes.clamp(1.0, 1440.0)
    } else {
        10.0
    };
    let now = Utc::now();
    let now_str = now.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let snooze_until_dt = now + Duration::milliseconds((safe_minutes * 60_000.0) as i64);
    let snooze_until = snooze_until_dt.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();

    let mut payload: Value = serde_json::from_str(&raw_payload).unwrap_or_else(|_| json!({}));
    if !payload.is_object() {
        payload = json!({});
    }

    if reminder_type == "event_reminder" {
        let ev: Option<(String, String, i64, Option<i64>, i64, Option<String>)> = conn
            .query_row(
                "SELECT title, start_time, all_day, reminder_minutes, is_archived, sync_state
                 FROM calendar_events
                 WHERE id = ?1 AND user_id = ?2",
                params![reference_id, user_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;

        let Some((title, start_time, all_day, reminder_minutes, is_archived, sync_state)) = ev
        else {
            return Ok(SnoozeOutcome::Dropped);
        };
        if is_archived != 0 || sync_state.as_deref() == Some("pending_delete") {
            return Ok(SnoozeOutcome::Dropped);
        }

        if all_day == 0 {
            let Some(start_utc) = parse_iso_or_ymd_utc(&start_time) else {
                return Ok(SnoozeOutcome::Dropped);
            };
            if start_utc <= snooze_until_dt {
                return Ok(SnoozeOutcome::Dropped);
            }
            let diff_ms = (start_utc - snooze_until_dt).num_milliseconds();
            let mins = (diff_ms + 59_999) / 60_000;
            let hours = ((mins as f64) / 60.0).round() as i64;
            let body = if mins == 1 {
                format!("\"{title}\" starts in 1 minute")
            } else if mins < 60 {
                format!("\"{title}\" starts in {mins} minutes")
            } else if hours == 1 {
                format!("\"{title}\" starts in 1 hour")
            } else {
                format!("\"{title}\" starts in {hours} hours")
            };
            payload["body"] = Value::String(body);
        } else {
            let sent_day = sent_scheduled_at.get(0..10).unwrap_or("");
            let snooze_day = snooze_until.get(0..10).unwrap_or("");
            if sent_day != snooze_day {
                return Ok(SnoozeOutcome::Dropped);
            }
            let body = if reminder_minutes.unwrap_or(0) >= 1440 {
                format!("\"{title}\" is tomorrow")
            } else {
                format!("\"{title}\" is today")
            };
            payload["body"] = Value::String(body);
        }
    } else {
        let task: Option<(String, i64)> = conn
            .query_row(
                "SELECT content, is_completed FROM tasks WHERE id = ?1 AND user_id = ?2",
                params![reference_id, user_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((content, is_completed)) = task else {
            return Ok(SnoozeOutcome::Dropped);
        };
        if is_completed != 0 {
            return Ok(SnoozeOutcome::Dropped);
        }
        let body = if reminder_type == "due_date" {
            format!("Your task \"{content}\" is due now.")
        } else {
            format!("Scheduled: {content}")
        };
        payload["body"] = Value::String(body);
    }

    let existing_pending: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM notification_queue
             WHERE user_id = ?1 AND type = ?2 AND reference_id = ?3 AND status = 'pending' AND scheduled_at > ?4
             LIMIT 1",
            params![user_id, reminder_type, reference_id, now_str],
            |r| r.get(0),
        )
        .optional()?;
    if existing_pending.is_some() {
        return Ok(SnoozeOutcome::Snoozed);
    }

    conn.execute(
        "INSERT INTO notification_queue (id, user_id, scheduled_at, type, payload, status, reference_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'pending', ?6, ?7)",
        params![
            new_id(),
            user_id,
            snooze_until,
            reminder_type,
            payload.to_string(),
            reference_id,
            now_str
        ],
    )?;

    Ok(SnoozeOutcome::Snoozed)
}

pub fn snooze_notification(
    conn: &Connection,
    user_id: &str,
    notification_id: &str,
    minutes: f64,
) -> rusqlite::Result<bool> {
    let safe_minutes = if minutes.is_finite() {
        minutes.clamp(1.0, 1440.0)
    } else {
        10.0
    };
    let next_at = (Utc::now() + Duration::milliseconds((safe_minutes * 60_000.0) as i64))
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let changes = conn.execute(
        "UPDATE notification_queue
         SET status = 'pending', scheduled_at = ?1, next_attempt_at = NULL, retry_count = 0
         WHERE id = ?2 AND user_id = ?3",
        params![next_at, notification_id, user_id],
    )?;
    Ok(changes > 0)
}
