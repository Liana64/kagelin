use crate::{
    AppState,
    auth::require_user,
    db::{clamp_pagination, new_id, now_iso},
    error::{ApiError, ApiResult},
    notifications::sync_timer_notifications,
    routes::{
        json_bool, json_bool_sql, json_i64, json_non_empty_str, json_opt_i64, json_opt_str,
        json_to_sql, parse_json_col, q_non_empty, read_json_object, stringify_json_field,
    },
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{get, patch, post},
};
use chrono::Utc;
use rusqlite::{OptionalExtension, Row, params, params_from_iter, types::Value as SqlValue};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc};

fn map_focus_log(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "task_id": row.get::<_, Option<String>>("task_id")?,
        "start_time": row.get::<_, String>("start_time")?,
        "end_time": row.get::<_, Option<String>>("end_time")?,
        "duration_seconds": row.get::<_, Option<i64>>("duration_seconds")?.unwrap_or(0),
        "created_at": row.get::<_, String>("created_at")?,
    }))
}

fn map_timer_state(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "mode": row.get::<_, Option<String>>("mode")?.unwrap_or_else(|| "focus".into()),
        "remaining_seconds": row.get::<_, Option<i64>>("remaining_seconds")?.unwrap_or(1500),
        "is_running": row.get::<_, i64>("is_running").unwrap_or(0) != 0,
        "active_task_id": row.get::<_, Option<String>>("active_task_id")?,
        "ends_at": row.get::<_, Option<String>>("ends_at")?,
        "source_device_id": row.get::<_, Option<String>>("source_device_id")?,
        "completed_sessions": row.get::<_, Option<i64>>("completed_sessions")?.unwrap_or(0),
        "settings": parse_json_col(row.get::<_, Option<String>>("settings")?, Value::Null),
        "updated_at": row.get::<_, String>("updated_at")?,
    }))
}

async fn list_focus_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (limit, offset) = clamp_pagination(
        q.get("limit").and_then(|s| s.parse().ok()),
        q.get("offset").and_then(|s| s.parse().ok()),
    );
    let ascending = q.get("ascending").map(String::as_str) == Some("true");
    let mut where_parts = vec!["user_id = ?"];
    let mut vals = vec![SqlValue::Text(auth.user_id.clone())];
    if let Some(s) = q_non_empty(&q, "startIso") {
        where_parts.push("start_time >= ?");
        vals.push(SqlValue::Text(s.to_string()));
    }
    if let Some(e) = q_non_empty(&q, "endIso") {
        where_parts.push("start_time <= ?");
        vals.push(SqlValue::Text(e.to_string()));
    }
    let where_clause = where_parts.join(" AND ");
    let dir = if ascending { "ASC" } else { "DESC" };
    let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM focus_logs WHERE {where_clause}"),
            params_from_iter(vals.iter()),
            |r| r.get(0),
        )?;
        let mut qvals = vals;
        qvals.push(SqlValue::Integer(limit));
        qvals.push(SqlValue::Integer(offset));
        let mut stmt = c.prepare(&format!(
            "SELECT * FROM focus_logs WHERE {where_clause} ORDER BY start_time {dir}, id ASC LIMIT ? OFFSET ?"
        ))?;
        let rows = stmt
            .query_map(params_from_iter(qvals.iter()), map_focus_log)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn focus_summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let start_iso = q
        .get("startIso")
        .cloned()
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".into());
    let (has_log, count, total_seconds) =
        state
            .db
            .with_conn(|c| -> rusqlite::Result<(bool, i64, i64)> {
                let has: Option<String> = c
                    .query_row(
                        "SELECT id FROM focus_logs WHERE user_id = ?1 LIMIT 1",
                        params![auth.user_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let cnt: i64 = c.query_row(
                    "SELECT COUNT(*) FROM focus_logs WHERE user_id = ?1 AND start_time >= ?2",
                    params![auth.user_id, start_iso],
                    |r| r.get(0),
                )?;
                let total: i64 = c.query_row(
                    "SELECT COALESCE(SUM(duration_seconds), 0) FROM focus_logs WHERE user_id = ?1 AND start_time >= ?2",
                    params![auth.user_id, start_iso],
                    |r| r.get(0),
                )?;
                Ok((has.is_some(), cnt, total))
            })?;
    Ok(Json(json!({
        "hasFocusLog": has_log,
        "count": count,
        "totalSeconds": total_seconds,
    })))
}

async fn focus_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let start_iso = q
        .get("startIso")
        .cloned()
        .unwrap_or_else(|| "1970-01-01T00:00:00.000Z".into());
    let habit_start = q.get("habitStartDate").cloned();

    let res = state.db.with_conn(|c| -> rusqlite::Result<Value> {
        let mut s1 = c.prepare(
            "SELECT completed_at FROM tasks WHERE user_id = ?1 AND is_completed = 1 AND completed_at >= ?2 ORDER BY completed_at ASC, id ASC",
        )?;
        let completed_ts: Vec<Value> = s1
            .query_map(params![auth.user_id, start_iso], |r| {
                Ok(json!({ "completed_at": r.get::<_, Option<String>>(0)? }))
            })?
            .collect::<rusqlite::Result<_>>()?;

        let mut s2 = c.prepare(
            "SELECT is_completed, completed_at, project_id, priority FROM tasks WHERE user_id = ?1 ORDER BY id ASC",
        )?;
        let stats_tasks: Vec<Value> = s2
            .query_map(params![auth.user_id], |r| {
                Ok(json!({
                    "is_completed": r.get::<_, i64>(0)? != 0,
                    "completed_at": r.get::<_, Option<String>>(1)?,
                    "project_id": r.get::<_, Option<String>>(2)?,
                    "priority": r.get::<_, i64>(3).unwrap_or(4),
                }))
            })?
            .collect::<rusqlite::Result<_>>()?;

        let stats_habit_entries: Vec<Value> = if let Some(hs) = habit_start {
            let mut s3 = c.prepare(
                "SELECT e.habit_id, e.date, e.value FROM habit_entries e JOIN habits h ON h.id = e.habit_id
                 WHERE h.user_id = ?1 AND e.date >= ?2 ORDER BY e.date ASC, e.id ASC",
            )?;
            s3.query_map(params![auth.user_id, hs], |r| {
                Ok(json!({
                    "habit_id": r.get::<_, String>(0)?,
                    "date": r.get::<_, String>(1)?,
                    "value": r.get::<_, f64>(2)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?
        } else {
            let mut s3 = c.prepare(
                "SELECT e.habit_id, e.date, e.value FROM habit_entries e JOIN habits h ON h.id = e.habit_id
                 WHERE h.user_id = ?1 ORDER BY e.date ASC, e.id ASC",
            )?;
            s3.query_map(params![auth.user_id], |r| {
                Ok(json!({
                    "habit_id": r.get::<_, String>(0)?,
                    "date": r.get::<_, String>(1)?,
                    "value": r.get::<_, f64>(2)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?
        };

        let mut s4 = c.prepare(
            "SELECT id, habit_type, target_type, target_value FROM habits WHERE user_id = ?1 ORDER BY id ASC",
        )?;
        let stats_habits: Vec<Value> = s4
            .query_map(params![auth.user_id], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "habit_type": r.get::<_, String>(1)?,
                    "target_type": r.get::<_, Option<String>>(2)?,
                    "target_value": r.get::<_, Option<f64>>(3)?,
                }))
            })?
            .collect::<rusqlite::Result<_>>()?;

        Ok(json!({
            "completedTaskTimestamps": completed_ts,
            "statsTasks": stats_tasks,
            "statsHabitEntries": stats_habit_entries,
            "statsHabits": stats_habits,
        }))
    })?;
    Ok(Json(res))
}

async fn create_focus_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = json_non_empty_str(&input, "id").unwrap_or_else(new_id);
    let created_at = json_opt_str(&input, "created_at").unwrap_or_else(now_iso);
    let start_time = json_opt_str(&input, "start_time")
        .ok_or_else(|| ApiError::bad_request("start_time required"))?;
    let log = state.db.with_conn(|c| -> rusqlite::Result<Value> {
        c.execute(
            "INSERT INTO focus_logs (id, user_id, task_id, start_time, end_time, duration_seconds, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                id,
                auth.user_id,
                json_opt_str(&input, "task_id"),
                start_time,
                json_opt_str(&input, "end_time"),
                json_opt_i64(&input, "duration_seconds"),
                created_at,
            ],
        )?;
        c.query_row(
            "SELECT * FROM focus_logs WHERE id = ?1",
            params![id],
            map_focus_log,
        )
    })?;
    Ok((StatusCode::CREATED, Json(json!({ "data": log }))))
}

async fn update_focus_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let updates = read_json_object(body).await?;
    let updated = state.db.with_conn(|c| -> rusqlite::Result<Option<Value>> {
        let existing = c
            .query_row(
                "SELECT * FROM focus_logs WHERE id = ?1 AND user_id = ?2",
                params![id, auth.user_id],
                map_focus_log,
            )
            .optional()?;
        if existing.is_none() {
            return Ok(None);
        }
        let mut sets = Vec::new();
        let mut vals = Vec::new();
        for key in ["task_id", "start_time", "end_time", "duration_seconds"] {
            if let Some(v) = updates.get(key) {
                sets.push(format!("{key} = ?"));
                vals.push(json_to_sql(v));
            }
        }
        if sets.is_empty() {
            return Ok(existing);
        }
        vals.push(SqlValue::Text(id.clone()));
        vals.push(SqlValue::Text(auth.user_id.clone()));
        c.execute(
            &format!(
                "UPDATE focus_logs SET {} WHERE id = ? AND user_id = ?",
                sets.join(", ")
            ),
            params_from_iter(vals.iter()),
        )?;
        c.query_row(
            "SELECT * FROM focus_logs WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_focus_log,
        )
        .optional()
    })?;
    let Some(log) = updated else {
        return Err(ApiError::not_found("Focus log not found"));
    };
    Ok(Json(json!({ "data": log })))
}

async fn delete_focus_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let deleted = state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM focus_logs WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    if deleted == 0 {
        return Err(ApiError::not_found("Focus log not found"));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn get_timer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let timer = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM user_timer_state WHERE user_id = ?1",
            params![auth.user_id],
            map_timer_state,
        )
        .optional()
    })?;
    Ok(Json(json!({ "data": timer })))
}

async fn upsert_timer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = json_non_empty_str(&input, "id").unwrap_or_else(new_id);
    let mode = json_opt_str(&input, "mode").unwrap_or_else(|| "focus".into());
    let is_running = json_bool(&input, "is_running", false);
    let ends_at = json_opt_str(&input, "ends_at");
    let updated_at = json_opt_str(&input, "updated_at").unwrap_or_else(now_iso);

    let timer = state.db.with_tx(|c| -> rusqlite::Result<Value> {
        c.execute(
            "INSERT INTO user_timer_state (
               id, user_id, mode, remaining_seconds, is_running, active_task_id,
               ends_at, source_device_id, completed_sessions, settings, updated_at
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)
             ON CONFLICT(user_id) DO UPDATE SET
               mode = excluded.mode,
               remaining_seconds = excluded.remaining_seconds,
               is_running = excluded.is_running,
               active_task_id = excluded.active_task_id,
               ends_at = excluded.ends_at,
               source_device_id = excluded.source_device_id,
               completed_sessions = excluded.completed_sessions,
               settings = excluded.settings,
               updated_at = excluded.updated_at",
            params![
                id,
                auth.user_id,
                mode,
                json_i64(&input, "remaining_seconds", 1500),
                if is_running { 1i64 } else { 0i64 },
                json_opt_str(&input, "active_task_id"),
                ends_at,
                json_opt_str(&input, "source_device_id"),
                json_i64(&input, "completed_sessions", 0),
                stringify_json_field(input.get("settings")),
                updated_at,
            ],
        )?;
        sync_timer_notifications(c, &auth.user_id, is_running, ends_at.as_deref(), &mode)?;
        c.query_row(
            "SELECT * FROM user_timer_state WHERE user_id = ?1",
            params![auth.user_id],
            map_timer_state,
        )
    })?;
    Ok(Json(json!({ "data": timer })))
}

async fn update_timer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let updates = read_json_object(body).await?;
    let updated = state.db.with_tx(|c| -> rusqlite::Result<Option<Value>> {
        let existing: Option<String> = c
            .query_row(
                "SELECT id FROM user_timer_state WHERE user_id = ?1",
                params![auth.user_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_none() {
            return Ok(None);
        }
        let mut sets = Vec::new();
        let mut vals = Vec::new();
        for key in [
            "mode",
            "remaining_seconds",
            "active_task_id",
            "ends_at",
            "source_device_id",
            "completed_sessions",
        ] {
            if let Some(v) = updates.get(key) {
                sets.push(format!("{key} = ?"));
                vals.push(json_to_sql(v));
            }
        }
        if let Some(v) = updates.get("is_running") {
            sets.push("is_running = ?".into());
            vals.push(json_bool_sql(v));
        }
        if let Some(v) = updates.get("settings") {
            sets.push("settings = ?".into());
            vals.push(match stringify_json_field(Some(v)) {
                Some(s) => SqlValue::Text(s),
                None => SqlValue::Null,
            });
        }
        sets.push("updated_at = ?".into());
        vals.push(SqlValue::Text(
            json_opt_str(&updates, "updated_at").unwrap_or_else(now_iso),
        ));
        vals.push(SqlValue::Text(auth.user_id.clone()));
        c.execute(
            &format!(
                "UPDATE user_timer_state SET {} WHERE user_id = ?",
                sets.join(", ")
            ),
            params_from_iter(vals.iter()),
        )?;
        let row = c.query_row(
            "SELECT * FROM user_timer_state WHERE user_id = ?1",
            params![auth.user_id],
            map_timer_state,
        )?;
        sync_timer_notifications(
            c,
            &auth.user_id,
            row.get("is_running")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            row.get("ends_at").and_then(|v| v.as_str()),
            row.get("mode").and_then(|v| v.as_str()).unwrap_or("focus"),
        )?;
        Ok(Some(row))
    })?;
    let Some(timer) = updated else {
        return Err(ApiError::not_found("Timer state not found"));
    };
    Ok(Json(json!({ "data": timer })))
}

async fn timer_now(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _ = require_user(&state.db, &headers)?;
    Ok(Json(
        json!({ "server_now_ms": Utc::now().timestamp_millis() }),
    ))
}

async fn claim_timer(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let Some(expected_ends_at) = json_non_empty_str(&input, "expectedEndsAt") else {
        return Err(ApiError::bad_request("expectedEndsAt required"));
    };
    let next = input.get("nextState").and_then(|v| v.as_object());
    let is_running = next
        .map(|m| json_bool(m, "is_running", false))
        .unwrap_or(false);
    let updated_at = next
        .and_then(|m| json_opt_str(m, "updated_at"))
        .unwrap_or_else(now_iso);

    let mut sets = vec!["is_running = ?".to_string(), "updated_at = ?".to_string()];
    let mut vals = vec![
        SqlValue::Integer(if is_running { 1 } else { 0 }),
        SqlValue::Text(updated_at),
    ];
    if let Some(m) = next {
        for key in [
            "mode",
            "remaining_seconds",
            "ends_at",
            "completed_sessions",
            "source_device_id",
            "active_task_id",
        ] {
            if let Some(v) = m.get(key) {
                sets.push(format!("{key} = ?"));
                vals.push(json_to_sql(v));
            }
        }
    }
    vals.push(SqlValue::Text(auth.user_id.clone()));
    vals.push(SqlValue::Text(expected_ends_at));

    let claimed = state.db.with_tx(|c| -> rusqlite::Result<bool> {
        let changes = c.execute(
            &format!(
                "UPDATE user_timer_state SET {} WHERE user_id = ? AND is_running = 1 AND ends_at = ?",
                sets.join(", ")
            ),
            params_from_iter(vals.iter()),
        )?;
        if changes > 0 {
            if let Some(row) = c
                .query_row(
                    "SELECT * FROM user_timer_state WHERE user_id = ?1",
                    params![auth.user_id],
                    map_timer_state,
                )
                .optional()?
            {
                sync_timer_notifications(
                    c,
                    &auth.user_id,
                    row.get("is_running").and_then(|v| v.as_bool()).unwrap_or(false),
                    row.get("ends_at").and_then(|v| v.as_str()),
                    row.get("mode").and_then(|v| v.as_str()).unwrap_or("focus"),
                )?;
            }
        }
        Ok(changes > 0)
    })?;
    Ok(Json(json!({ "claimed": claimed })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/focus-logs", get(list_focus_logs).post(create_focus_log))
        .route("/focus-logs/summary", get(focus_summary))
        .route("/focus-logs/stats", get(focus_stats))
        .route(
            "/focus-logs/{id}",
            patch(update_focus_log).delete(delete_focus_log),
        )
        .route(
            "/timer",
            get(get_timer).put(upsert_timer).patch(update_timer),
        )
        .route("/timer/now", get(timer_now))
        .route("/timer/claim", post(claim_timer))
}
