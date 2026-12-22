use crate::{
    AppState,
    auth::require_user,
    db::{clamp_pagination, new_id, now_iso},
    error::{ApiError, ApiResult},
    notifications::{cancel_event_notifications, sync_event_notifications},
    routes::{
        json_bool, json_bool_sql, json_non_empty_str, json_opt_i64, json_opt_str, json_to_sql,
        parse_if_match, parse_json_col, q_non_empty, read_json_object, stringify_json_field,
    },
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use rusqlite::{OptionalExtension, Row, params, params_from_iter, types::Value as SqlValue};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

fn map_event(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "title": row.get::<_, Option<String>>("title")?,
        "description": row.get::<_, Option<String>>("description")?,
        "location": row.get::<_, Option<String>>("location")?,
        "start_time": row.get::<_, String>("start_time")?,
        "end_time": row.get::<_, String>("end_time")?,
        "all_day": row.get::<_, i64>("all_day").unwrap_or(0) != 0,
        "color": row.get::<_, Option<String>>("color")?.unwrap_or_else(|| "#4B6CB7".into()),
        "category": row.get::<_, Option<String>>("category")?,
        "recurrence_rule": row.get::<_, Option<String>>("recurrence_rule")?,
        "remote_id": row.get::<_, Option<String>>("remote_id")?,
        "remote_calendar_id": row.get::<_, Option<String>>("remote_calendar_id")?,
        "etag": row.get::<_, Option<String>>("etag")?,
        "ics_uid": row.get::<_, Option<String>>("ics_uid")?,
        "sync_state": row.get::<_, Option<String>>("sync_state")?,
        "is_archived": row.get::<_, i64>("is_archived").unwrap_or(0) != 0,
        "reminder_minutes": row.get::<_, Option<i64>>("reminder_minutes")?,
        "metadata": parse_json_col(row.get::<_, Option<String>>("metadata")?, Value::Null),
        "version": row.get::<_, i64>("version").unwrap_or(1),
        "created_at": row.get::<_, String>("created_at")?,
        "updated_at": row.get::<_, String>("updated_at")?,
    }))
}

fn map_external_calendar(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "provider": row.get::<_, String>("provider")?,
        "name": row.get::<_, Option<String>>("name")?,
        "color": row.get::<_, Option<String>>("color")?.unwrap_or_else(|| "#4B6CB7".into()),
        "server_url": row.get::<_, Option<String>>("server_url")?,
        "calendar_url": row.get::<_, Option<String>>("calendar_url")?,
        "principal_url": row.get::<_, Option<String>>("principal_url")?,
        "username": row.get::<_, Option<String>>("username")?,
        "oauth_provider_token_id": row.get::<_, Option<String>>("oauth_provider_token_id")?,
        "remote_calendar_id": row.get::<_, Option<String>>("remote_calendar_id")?,
        "sync_token": row.get::<_, Option<String>>("sync_token")?,
        "last_sync_at": row.get::<_, Option<String>>("last_sync_at")?,
        "sync_status": row.get::<_, Option<String>>("sync_status")?.unwrap_or_else(|| "pending".into()),
        "sync_error": row.get::<_, Option<String>>("sync_error")?,
        "sync_enabled": row.get::<_, i64>("sync_enabled").unwrap_or(1) != 0,
        "sync_direction": row.get::<_, Option<String>>("sync_direction")?.unwrap_or_else(|| "bidirectional".into()),
        "is_premium_provider": row.get::<_, i64>("is_premium_provider").unwrap_or(0) != 0,
        "connection_id": row.get::<_, Option<String>>("connection_id")?,
        "component_type": row.get::<_, Option<String>>("component_type")?.unwrap_or_else(|| "vevent".into()),
        "linked_project_id": row.get::<_, Option<String>>("linked_project_id")?,
        "created_at": row.get::<_, String>("created_at")?,
        "updated_at": row.get::<_, String>("updated_at")?,
    }))
}

async fn list_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (limit, offset) = clamp_pagination(
        q.get("limit").and_then(|s| s.parse().ok()),
        q.get("offset").and_then(|s| s.parse().ok()),
    );

    if let Some(cal_id) = q_non_empty(&q, "remoteCalendarId") {
        let pending_only = q.get("pendingOnly").map(String::as_str) == Some("true");
        let pending_clause = if pending_only {
            "AND sync_state IS NOT NULL"
        } else {
            ""
        };
        let rows: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
            let mut stmt = c.prepare(&format!(
                "SELECT * FROM calendar_events WHERE user_id = ?1 AND remote_calendar_id = ?2 {pending_clause} ORDER BY start_time ASC LIMIT ?3 OFFSET ?4"
            ))?;
            let it = stmt.query_map(params![auth.user_id, cal_id, limit + 1, offset], map_event)?;
            it.collect()
        })?;
        let has_more = (rows.len() as i64) > limit;
        let items: Vec<Value> = rows.into_iter().take(limit as usize).collect();
        return Ok(Json(json!({ "items": items, "hasMore": has_more })));
    }

    let mut where_parts = vec!["user_id = ?"];
    let mut vals = vec![SqlValue::Text(auth.user_id.clone())];
    match q.get("isArchived").map(String::as_str) {
        Some("true") => {
            where_parts.push("is_archived = ?");
            vals.push(SqlValue::Integer(1));
        }
        Some("false") => {
            where_parts.push("is_archived = ?");
            vals.push(SqlValue::Integer(0));
        }
        _ => {}
    }
    if let Some(start_iso) = q_non_empty(&q, "startIso") {
        where_parts.push("end_time >= ?");
        vals.push(SqlValue::Text(start_iso.to_string()));
    }
    if let Some(end_iso) = q_non_empty(&q, "endIso") {
        where_parts.push("start_time <= ?");
        vals.push(SqlValue::Text(end_iso.to_string()));
    }

    let where_clause = where_parts.join(" AND ");
    let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM calendar_events WHERE {where_clause}"),
            params_from_iter(vals.iter()),
            |r| r.get(0),
        )?;
        let mut qvals = vals;
        qvals.push(SqlValue::Integer(limit));
        qvals.push(SqlValue::Integer(offset));
        let mut stmt = c.prepare(&format!(
            "SELECT * FROM calendar_events WHERE {where_clause} ORDER BY start_time ASC, id ASC LIMIT ? OFFSET ?"
        ))?;
        let rows = stmt
            .query_map(params_from_iter(qvals.iter()), map_event)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn list_calendar_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let rows: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = c.prepare(
            "SELECT t.id, t.content, t.do_date, t.due_date, t.project_id, p.color AS project_color
             FROM tasks t
             LEFT JOIN projects p ON p.id = t.project_id
             WHERE t.user_id = ?1 AND (t.do_date IS NOT NULL OR t.due_date IS NOT NULL)
             ORDER BY (t.do_date IS NULL) ASC, t.do_date ASC, (t.due_date IS NULL) ASC, t.due_date ASC, t.id ASC",
        )?;
        let it = stmt.query_map(params![auth.user_id], |r| {
            let color: Option<String> = r.get(5)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "content": r.get::<_, Option<String>>(1)?,
                "do_date": r.get::<_, Option<String>>(2)?,
                "due_date": r.get::<_, Option<String>>(3)?,
                "project_id": r.get::<_, Option<String>>(4)?,
                "projects": color.map(|c| json!({ "color": c })),
            }))
        })?;
        it.collect()
    })?;
    Ok(Json(json!({ "data": rows })))
}

async fn list_ics_uids(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let uids: Vec<String> = state.db.with_conn(|c| -> rusqlite::Result<Vec<String>> {
        let mut stmt = c.prepare(
            "SELECT ics_uid FROM calendar_events WHERE user_id = ?1 AND ics_uid IS NOT NULL ORDER BY ics_uid ASC",
        )?;
        let it = stmt.query_map(params![auth.user_id], |r| r.get(0))?;
        it.collect()
    })?;
    Ok(Json(json!({ "data": uids })))
}

async fn get_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let ev = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM calendar_events WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_event,
        )
        .optional()
    })?;
    let Some(ev) = ev else {
        return Err(ApiError::not_found("Event not found"));
    };
    Ok(Json(json!({ "data": ev })))
}

async fn create_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = json_non_empty_str(&input, "id").unwrap_or_else(new_id);
    let now = now_iso();
    let created_at = json_opt_str(&input, "created_at").unwrap_or_else(|| now.clone());
    let updated_at = json_opt_str(&input, "updated_at").unwrap_or(now);
    let title = json_opt_str(&input, "title").unwrap_or_default();
    let start_time = json_opt_str(&input, "start_time")
        .ok_or_else(|| ApiError::bad_request("start_time required"))?;
    let end_time = json_opt_str(&input, "end_time")
        .ok_or_else(|| ApiError::bad_request("end_time required"))?;
    let is_archived = json_bool(&input, "is_archived", false);
    let reminder_minutes = json_opt_i64(&input, "reminder_minutes");
    let recurrence_rule = json_opt_str(&input, "recurrence_rule");
    let metadata = stringify_json_field(input.get("metadata")).unwrap_or_else(|| "{}".into());

    let ev = state.db.with_tx(|c| -> ApiResult<Value> {
        let changes = c.execute(
            "INSERT INTO calendar_events (
               id, user_id, title, description, location, start_time, end_time,
               all_day, reminder_minutes, color, category, recurrence_rule,
               remote_id, remote_calendar_id, etag, ics_uid, sync_state,
               is_archived, metadata, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)
             ON CONFLICT(id) DO NOTHING",
            params![
                id,
                auth.user_id,
                title,
                json_opt_str(&input, "description"),
                json_opt_str(&input, "location"),
                start_time,
                end_time,
                if json_bool(&input, "all_day", false) {
                    1i64
                } else {
                    0i64
                },
                reminder_minutes,
                json_opt_str(&input, "color").unwrap_or_else(|| "#4B6CB7".into()),
                json_opt_str(&input, "category"),
                recurrence_rule,
                json_opt_str(&input, "remote_id"),
                json_opt_str(&input, "remote_calendar_id"),
                json_opt_str(&input, "etag"),
                json_opt_str(&input, "ics_uid"),
                json_opt_str(&input, "sync_state"),
                if is_archived { 1i64 } else { 0i64 },
                metadata,
                created_at,
                updated_at,
            ],
        )?;
        let row = c
            .query_row(
                "SELECT * FROM calendar_events WHERE id = ?1 AND user_id = ?2",
                params![id, auth.user_id],
                map_event,
            )
            .optional()?
            .ok_or_else(|| ApiError::Conflict(format!("Event {id} belongs to another user")))?;

        if changes > 0 {
            sync_event_notifications(
                c,
                &auth.user_id,
                &id,
                &title,
                &start_time,
                reminder_minutes,
                recurrence_rule.as_deref(),
                is_archived,
            )?;
        }
        Ok(row)
    })?;

    Ok((StatusCode::CREATED, Json(json!({ "data": ev }))))
}

async fn update_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let expected_ver = parse_if_match(&headers)?;
    let updates = read_json_object(body).await?;

    let mut sets = Vec::new();
    let mut vals = Vec::new();
    for key in [
        "title",
        "description",
        "location",
        "start_time",
        "end_time",
        "reminder_minutes",
        "color",
        "category",
        "recurrence_rule",
        "remote_id",
        "remote_calendar_id",
        "etag",
        "ics_uid",
        "sync_state",
    ] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_to_sql(v));
        }
    }
    for key in ["all_day", "is_archived"] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_bool_sql(v));
        }
    }
    if let Some(v) = updates.get("metadata") {
        sets.push("metadata = ?".into());
        vals.push(SqlValue::Text(
            stringify_json_field(Some(v)).unwrap_or_else(|| "{}".into()),
        ));
    }
    sets.push("updated_at = ?".into());
    vals.push(SqlValue::Text(
        json_opt_str(&updates, "updated_at").unwrap_or_else(now_iso),
    ));
    sets.push("version = version + 1".into());

    let updated = state.db.with_tx(|c| -> ApiResult<Option<Value>> {
        let row = if let Some(ev) = expected_ver {
            vals.push(SqlValue::Text(id.clone()));
            vals.push(SqlValue::Text(auth.user_id.clone()));
            vals.push(SqlValue::Integer(ev));
            let sql = format!(
                "UPDATE calendar_events SET {} WHERE id = ? AND user_id = ? AND version = ? RETURNING *",
                sets.join(", ")
            );
            let r = c
                .query_row(&sql, params_from_iter(vals.iter()), map_event)
                .optional()?;
            match r {
                Some(r) => r,
                None => {
                    let current: Option<i64> = c
                        .query_row(
                            "SELECT version FROM calendar_events WHERE id = ?1 AND user_id = ?2",
                            params![id, auth.user_id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if let Some(actual) = current {
                        return Err(ApiError::VersionConflict {
                            entity_type: "event",
                            entity_id: id,
                            expected_version: ev,
                            actual_version: actual,
                        });
                    }
                    return Err(ApiError::not_found("Event not found"));
                }
            }
        } else {
            vals.push(SqlValue::Text(id.clone()));
            vals.push(SqlValue::Text(auth.user_id.clone()));
            let sql = format!(
                "UPDATE calendar_events SET {} WHERE id = ? AND user_id = ? RETURNING *",
                sets.join(", ")
            );
            let Some(r) = c
                .query_row(&sql, params_from_iter(vals.iter()), map_event)
                .optional()?
            else {
                return Ok(None);
            };
            r
        };

        if updates.contains_key("start_time")
            || updates.contains_key("reminder_minutes")
            || updates.contains_key("recurrence_rule")
            || updates.contains_key("is_archived")
        {
            sync_event_notifications(
                c,
                &auth.user_id,
                &id,
                row.get("title").and_then(|v| v.as_str()).unwrap_or(""),
                row.get("start_time").and_then(|v| v.as_str()).unwrap_or(""),
                row.get("reminder_minutes").and_then(|v| v.as_i64()),
                row.get("recurrence_rule").and_then(|v| v.as_str()),
                row.get("is_archived").and_then(|v| v.as_bool()).unwrap_or(false),
            )?;
        }
        Ok(Some(row))
    })?;

    let Some(ev) = updated else {
        return Err(ApiError::not_found("Event not found"));
    };
    Ok(Json(json!({ "data": ev })))
}

async fn delete_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_tx(|c| -> rusqlite::Result<()> {
        cancel_event_notifications(c, &auth.user_id, &id)?;
        c.execute(
            "DELETE FROM calendar_events WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn batch_upsert_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let rows = input
        .get("rows")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !rows.is_empty() {
        let now = now_iso();
        for chunk in rows.chunks(100) {
            state.db.with_tx(|c| -> rusqlite::Result<()> {
                let mut stmt = c.prepare(
                    "INSERT INTO calendar_events (
                      id, user_id, title, description, location,
                      start_time, end_time, all_day, reminder_minutes,
                      color, category, recurrence_rule,
                      remote_id, remote_calendar_id, etag, ics_uid, sync_state,
                      is_archived, metadata, created_at, updated_at
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21)
                    ON CONFLICT(id) DO UPDATE SET
                      title = excluded.title,
                      description = excluded.description,
                      location = excluded.location,
                      start_time = excluded.start_time,
                      end_time = excluded.end_time,
                      all_day = excluded.all_day,
                      reminder_minutes = excluded.reminder_minutes,
                      color = excluded.color,
                      category = excluded.category,
                      recurrence_rule = excluded.recurrence_rule,
                      remote_id = excluded.remote_id,
                      remote_calendar_id = excluded.remote_calendar_id,
                      etag = excluded.etag,
                      ics_uid = excluded.ics_uid,
                      sync_state = excluded.sync_state,
                      is_archived = excluded.is_archived,
                      metadata = excluded.metadata,
                      version = calendar_events.version + 1,
                      updated_at = excluded.updated_at
                    WHERE calendar_events.user_id = excluded.user_id",
                )?;
                for r in chunk {
                    let Some(obj) = r.as_object() else { continue };
                    let id = json_opt_str(obj, "id")
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(new_id);
                    stmt.execute(params![
                        id,
                        auth.user_id,
                        json_opt_str(obj, "title").unwrap_or_default(),
                        json_opt_str(obj, "description"),
                        json_opt_str(obj, "location"),
                        json_opt_str(obj, "start_time").unwrap_or_default(),
                        json_opt_str(obj, "end_time").unwrap_or_default(),
                        if json_bool(obj, "all_day", false) { 1i64 } else { 0i64 },
                        json_opt_i64(obj, "reminder_minutes"),
                        json_opt_str(obj, "color").unwrap_or_else(|| "#4B6CB7".into()),
                        json_opt_str(obj, "category"),
                        json_opt_str(obj, "recurrence_rule"),
                        json_opt_str(obj, "remote_id"),
                        json_opt_str(obj, "remote_calendar_id"),
                        json_opt_str(obj, "etag"),
                        json_opt_str(obj, "ics_uid"),
                        json_opt_str(obj, "sync_state"),
                        if json_bool(obj, "is_archived", false) { 1i64 } else { 0i64 },
                        stringify_json_field(obj.get("metadata")).unwrap_or_else(|| "{}".into()),
                        json_opt_str(obj, "created_at").unwrap_or_else(|| now.clone()),
                        json_opt_str(obj, "updated_at").unwrap_or_else(|| now.clone()),
                    ])?;
                }
                Ok(())
            })?;
        }
    }
    Ok(Json(json!({ "ok": true })))
}

async fn cas_clear_event_sync(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let expected = json_opt_str(&input, "expectedUpdatedAt").unwrap_or_default();
    let updates = input.get("updates").and_then(|v| v.as_object());

    let mut sets = vec![
        "sync_state = NULL".to_string(),
        "updated_at = ?".to_string(),
    ];
    let mut vals = vec![SqlValue::Text(now_iso())];
    if let Some(u) = updates {
        if let Some(rem) = u.get("remote_id") {
            sets.push("remote_id = ?".into());
            vals.push(json_to_sql(rem));
        }
        if let Some(et) = u.get("etag") {
            sets.push("etag = ?".into());
            vals.push(json_to_sql(et));
        }
    }
    vals.push(SqlValue::Text(id));
    vals.push(SqlValue::Text(auth.user_id));
    vals.push(SqlValue::Text(expected));

    let changed = state.db.with_conn(|c| {
        c.execute(
            &format!(
                "UPDATE calendar_events SET {} WHERE id = ? AND user_id = ? AND updated_at = ?",
                sets.join(", ")
            ),
            params_from_iter(vals.iter()),
        )
    })?;
    Ok(Json(json!({ "updated": changed > 0 })))
}

async fn list_external_calendars(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (limit, offset) = clamp_pagination(
        q.get("limit").and_then(|s| s.parse().ok()),
        q.get("offset").and_then(|s| s.parse().ok()),
    );
    let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
        let total: i64 = c.query_row(
            "SELECT COUNT(*) FROM external_calendars WHERE user_id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        )?;
        let mut stmt = c.prepare(
            "SELECT * FROM external_calendars WHERE user_id = ?1 ORDER BY created_at ASC, id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![auth.user_id, limit, offset], map_external_calendar)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn first_bidirectional_calendar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let id: Option<String> = state.db.with_conn(|c| {
        c.query_row(
            "SELECT id FROM external_calendars WHERE user_id = ?1 AND sync_direction = 'bidirectional' AND sync_enabled = 1 ORDER BY created_at ASC LIMIT 1",
            params![auth.user_id],
            |r| r.get(0),
        )
        .optional()
    })?;
    Ok(Json(json!({ "id": id })))
}

async fn upsert_external_calendar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = json_non_empty_str(&input, "id").unwrap_or_else(new_id);
    let now = now_iso();
    state.db.with_conn(|c| {
        c.execute(
            "INSERT INTO external_calendars (
               id, user_id, provider, name, color, server_url, calendar_url,
               principal_url, username, oauth_provider_token_id, remote_calendar_id,
               sync_token, last_sync_at, sync_status, sync_error, sync_enabled,
               sync_direction, is_premium_provider, connection_id, component_type,
               linked_project_id, created_at, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)
             ON CONFLICT(id) DO UPDATE SET
               provider = excluded.provider,
               name = excluded.name,
               color = excluded.color,
               server_url = excluded.server_url,
               calendar_url = excluded.calendar_url,
               principal_url = excluded.principal_url,
               username = excluded.username,
               oauth_provider_token_id = excluded.oauth_provider_token_id,
               remote_calendar_id = excluded.remote_calendar_id,
               sync_token = excluded.sync_token,
               last_sync_at = excluded.last_sync_at,
               sync_status = excluded.sync_status,
               sync_error = excluded.sync_error,
               sync_enabled = excluded.sync_enabled,
               sync_direction = excluded.sync_direction,
               is_premium_provider = excluded.is_premium_provider,
               connection_id = excluded.connection_id,
               component_type = excluded.component_type,
               linked_project_id = excluded.linked_project_id,
               updated_at = excluded.updated_at
             WHERE external_calendars.user_id = ?24",
            params![
                id,
                auth.user_id,
                json_opt_str(&input, "provider").unwrap_or_else(|| "caldav".into()),
                json_opt_str(&input, "name").unwrap_or_default(),
                json_opt_str(&input, "color").unwrap_or_else(|| "#4B6CB7".into()),
                json_opt_str(&input, "server_url"),
                json_opt_str(&input, "calendar_url"),
                json_opt_str(&input, "principal_url"),
                json_opt_str(&input, "username"),
                json_opt_str(&input, "oauth_provider_token_id"),
                json_opt_str(&input, "remote_calendar_id"),
                json_opt_str(&input, "sync_token"),
                json_opt_str(&input, "last_sync_at"),
                json_opt_str(&input, "sync_status").unwrap_or_else(|| "pending".into()),
                json_opt_str(&input, "sync_error"),
                if json_bool(&input, "sync_enabled", true) { 1i64 } else { 0i64 },
                json_opt_str(&input, "sync_direction").unwrap_or_else(|| "bidirectional".into()),
                if json_bool(&input, "is_premium_provider", false) { 1i64 } else { 0i64 },
                json_opt_str(&input, "connection_id"),
                json_opt_str(&input, "component_type").unwrap_or_else(|| "vevent".into()),
                json_opt_str(&input, "linked_project_id"),
                json_opt_str(&input, "created_at").unwrap_or_else(|| now.clone()),
                json_opt_str(&input, "updated_at").unwrap_or(now),
                auth.user_id,
            ],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn get_external_calendar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let cal = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM external_calendars WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_external_calendar,
        )
        .optional()
    })?;
    Ok(Json(cal.unwrap_or(Value::Null)))
}

async fn update_external_calendar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let patch = read_json_object(body).await?;
    let mut sets = Vec::new();
    let mut vals = Vec::new();
    for key in [
        "name",
        "color",
        "sync_direction",
        "sync_token",
        "last_sync_at",
        "sync_status",
        "sync_error",
        "calendar_url",
        "principal_url",
        "remote_calendar_id",
        "connection_id",
        "component_type",
        "linked_project_id",
    ] {
        if let Some(v) = patch.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_to_sql(v));
        }
    }
    if let Some(v) = patch.get("sync_enabled") {
        sets.push("sync_enabled = ?".into());
        vals.push(json_bool_sql(v));
    }
    if !sets.is_empty() {
        sets.push("updated_at = ?".into());
        vals.push(SqlValue::Text(now_iso()));
        vals.push(SqlValue::Text(id));
        vals.push(SqlValue::Text(auth.user_id));
        state.db.with_conn(|c| {
            c.execute(
                &format!(
                    "UPDATE external_calendars SET {} WHERE id = ? AND user_id = ?",
                    sets.join(", ")
                ),
                params_from_iter(vals.iter()),
            )
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn delete_external_calendar(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM external_calendars WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/events", get(list_events).post(create_event))
        .route("/events/calendar-tasks", get(list_calendar_tasks))
        .route("/events/ics-uids", get(list_ics_uids))
        .route("/events/batch-upsert", post(batch_upsert_events))
        .route(
            "/events/{id}",
            get(get_event).patch(update_event).delete(delete_event),
        )
        .route("/events/{id}/cas-clear-sync", post(cas_clear_event_sync))
        .route(
            "/external-calendars",
            get(list_external_calendars).post(upsert_external_calendar),
        )
        .route(
            "/external-calendars/first-bidirectional",
            get(first_bidirectional_calendar),
        )
        .route(
            "/external-calendars/{id}",
            get(get_external_calendar)
                .patch(update_external_calendar)
                .delete(delete_external_calendar),
        )
}
