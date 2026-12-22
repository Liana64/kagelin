use crate::{
    AppState,
    auth::require_user,
    db::{clamp_pagination, new_id, now_iso},
    error::{ApiError, ApiResult},
    notifications::{cancel_task_notifications, sync_task_notifications},
    routes::{
        json_bool, json_bool_sql, json_i64, json_non_empty_str, json_opt_str, json_to_sql,
        parse_if_match, parse_json_col, placeholders, q_non_empty, read_json_object,
        stringify_json_field,
    },
};
use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    routing::{delete, get, patch, post},
};
use chrono::{Local, TimeZone, Utc};
use rusqlite::{OptionalExtension, Row, params, params_from_iter, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use std::{collections::HashMap, sync::Arc};

fn map_project(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "name": row.get::<_, Option<String>>("name")?,
        "color": row.get::<_, Option<String>>("color")?.unwrap_or_else(|| "#D0BCFF".into()),
        "view_style": row.get::<_, Option<String>>("view_style")?.unwrap_or_else(|| "list".into()),
        "is_inbox": row.get::<_, i64>("is_inbox").unwrap_or(0) != 0,
        "is_archived": row.get::<_, i64>("is_archived").unwrap_or(0) != 0,
        "version": row.get::<_, i64>("version").unwrap_or(1),
        "created_at": row.get::<_, String>("created_at")?,
        "updated_at": row.get::<_, String>("updated_at")?,
    }))
}

fn map_task(row: &Row<'_>, with_project_archived: bool) -> rusqlite::Result<Value> {
    let mut obj = Map::new();
    obj.insert("id".into(), json!(row.get::<_, String>("id")?));
    obj.insert("user_id".into(), json!(row.get::<_, String>("user_id")?));
    obj.insert(
        "project_id".into(),
        json!(row.get::<_, Option<String>>("project_id")?),
    );
    obj.insert(
        "parent_id".into(),
        json!(row.get::<_, Option<String>>("parent_id")?),
    );
    obj.insert(
        "content".into(),
        json!(row.get::<_, Option<String>>("content")?),
    );
    obj.insert(
        "description".into(),
        json!(row.get::<_, Option<String>>("description")?),
    );
    obj.insert(
        "priority".into(),
        json!(row.get::<_, i64>("priority").unwrap_or(4)),
    );
    obj.insert(
        "due_date".into(),
        json!(row.get::<_, Option<String>>("due_date")?),
    );
    obj.insert(
        "do_date".into(),
        json!(row.get::<_, Option<String>>("do_date")?),
    );
    obj.insert(
        "is_evening".into(),
        json!(row.get::<_, i64>("is_evening").unwrap_or(0) != 0),
    );
    obj.insert(
        "is_completed".into(),
        json!(row.get::<_, i64>("is_completed").unwrap_or(0) != 0),
    );
    obj.insert(
        "completed_at".into(),
        json!(row.get::<_, Option<String>>("completed_at")?),
    );
    obj.insert(
        "day_order".into(),
        json!(row.get::<_, i64>("day_order").unwrap_or(0)),
    );
    obj.insert(
        "recurrence".into(),
        parse_json_col(row.get::<_, Option<String>>("recurrence")?, Value::Null),
    );
    obj.insert(
        "recurring_series_id".into(),
        json!(row.get::<_, Option<String>>("recurring_series_id")?),
    );
    obj.insert(
        "reminder_days".into(),
        json!(row.get::<_, Option<i64>>("reminder_days")?.unwrap_or(127)),
    );
    obj.insert(
        "google_event_id".into(),
        json!(row.get::<_, Option<String>>("google_event_id")?),
    );
    obj.insert(
        "google_etag".into(),
        json!(row.get::<_, Option<String>>("google_etag")?),
    );
    obj.insert(
        "remote_calendar_id".into(),
        json!(row.get::<_, Option<String>>("remote_calendar_id")?),
    );
    obj.insert(
        "remote_id".into(),
        json!(row.get::<_, Option<String>>("remote_id")?),
    );
    obj.insert("etag".into(), json!(row.get::<_, Option<String>>("etag")?));
    obj.insert(
        "ics_uid".into(),
        json!(row.get::<_, Option<String>>("ics_uid")?),
    );
    obj.insert(
        "sync_state".into(),
        json!(row.get::<_, Option<String>>("sync_state")?),
    );
    obj.insert(
        "version".into(),
        json!(row.get::<_, i64>("version").unwrap_or(1)),
    );
    obj.insert(
        "created_at".into(),
        json!(row.get::<_, String>("created_at")?),
    );
    obj.insert(
        "updated_at".into(),
        json!(row.get::<_, String>("updated_at")?),
    );

    if with_project_archived {
        let archived: Option<i64> = row.get("project_is_archived")?;
        obj.insert(
            "projects".into(),
            match archived {
                Some(v) => json!({ "is_archived": v != 0 }),
                None => Value::Null,
            },
        );
    }

    Ok(Value::Object(obj))
}

async fn list_projects(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let archived_filter = match q.get("isArchived").map(String::as_str) {
        Some("true") => Some(1i64),
        Some("false") => Some(0i64),
        _ => None,
    };
    let data: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        if let Some(a) = archived_filter {
            let mut stmt = c.prepare(
                "SELECT * FROM projects WHERE user_id = ?1 AND is_archived = ?2 ORDER BY sort_order ASC, created_at ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![auth.user_id, a], map_project)?;
            rows.collect()
        } else {
            let mut stmt = c.prepare(
                "SELECT * FROM projects WHERE user_id = ?1 ORDER BY sort_order ASC, created_at ASC, id ASC",
            )?;
            let rows = stmt.query_map(params![auth.user_id], map_project)?;
            rows.collect()
        }
    })?;
    let total = data.len();
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn get_inbox_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let project = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM projects WHERE user_id = ?1 AND is_inbox = 1 LIMIT 1",
            params![auth.user_id],
            map_project,
        )
        .optional()
    })?;
    Ok(Json(json!({ "data": project })))
}

async fn get_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let project = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM projects WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_project,
        )
        .optional()
    })?;
    let Some(project) = project else {
        return Err(ApiError::not_found("Project not found"));
    };
    Ok(Json(json!({ "data": project })))
}

async fn create_project(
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
    let name = json_opt_str(&input, "name").unwrap_or_default();
    let color = json_opt_str(&input, "color").unwrap_or_else(|| "#D0BCFF".into());
    let view_style = json_opt_str(&input, "view_style").unwrap_or_else(|| "list".into());
    let is_inbox = if json_bool(&input, "is_inbox", false) {
        1i64
    } else {
        0i64
    };
    let is_archived = if json_bool(&input, "is_archived", false) {
        1i64
    } else {
        0i64
    };
    let sort_order = json_i64(&input, "sort_order", 0);

    let project = state.db.with_conn(|c| -> ApiResult<Value> {
        c.execute(
            "INSERT INTO projects (id, user_id, name, color, view_style, is_inbox, is_archived, sort_order, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO NOTHING",
            params![
                id,
                auth.user_id,
                name,
                color,
                view_style,
                is_inbox,
                is_archived,
                sort_order,
                created_at,
                updated_at
            ],
        )?;
        c.query_row(
            "SELECT * FROM projects WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_project,
        )
        .optional()?
        .ok_or_else(|| ApiError::Conflict(format!("Project {id} belongs to another user")))
    })?;

    Ok((StatusCode::CREATED, Json(json!({ "data": project }))))
}

async fn batch_delete_projects(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let ids: Vec<String> = input
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if !ids.is_empty() {
        state.db.with_tx(|c| -> rusqlite::Result<()> {
            for chunk in ids.chunks(500) {
                let ph = placeholders(chunk.len());
                let mut vals = Vec::with_capacity(chunk.len() + 1);
                vals.push(SqlValue::Text(auth.user_id.clone()));
                for id in chunk {
                    vals.push(SqlValue::Text(id.clone()));
                }
                c.execute(
                    &format!("DELETE FROM projects WHERE user_id = ? AND id IN ({ph})"),
                    params_from_iter(vals.iter()),
                )?;
            }
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn update_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let expected_ver = parse_if_match(&headers)?;
    let updates = read_json_object(body).await?;

    let mut sets: Vec<String> = Vec::new();
    let mut vals: Vec<SqlValue> = Vec::new();
    for key in ["name", "color", "view_style", "sort_order"] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_to_sql(v));
        }
    }
    for key in ["is_inbox", "is_archived"] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_bool_sql(v));
        }
    }
    sets.push("updated_at = ?".into());
    vals.push(SqlValue::Text(
        json_opt_str(&updates, "updated_at").unwrap_or_else(now_iso),
    ));
    sets.push("version = version + 1".into());

    let updated = state.db.with_conn(|c| -> ApiResult<Option<Value>> {
        if let Some(ev) = expected_ver {
            vals.push(SqlValue::Text(id.clone()));
            vals.push(SqlValue::Text(auth.user_id.clone()));
            vals.push(SqlValue::Integer(ev));
            let sql = format!(
                "UPDATE projects SET {} WHERE id = ? AND user_id = ? AND version = ? RETURNING *",
                sets.join(", ")
            );
            let row = c
                .query_row(&sql, params_from_iter(vals.iter()), map_project)
                .optional()?;
            if let Some(r) = row {
                return Ok(Some(r));
            }
            let current: Option<i64> = c
                .query_row(
                    "SELECT version FROM projects WHERE id = ?1 AND user_id = ?2",
                    params![id, auth.user_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(actual) = current {
                return Err(ApiError::VersionConflict {
                    entity_type: "project",
                    entity_id: id,
                    expected_version: ev,
                    actual_version: actual,
                });
            }
            return Err(ApiError::not_found("Project not found"));
        }
        vals.push(SqlValue::Text(id.clone()));
        vals.push(SqlValue::Text(auth.user_id.clone()));
        let sql = format!(
            "UPDATE projects SET {} WHERE id = ? AND user_id = ? RETURNING *",
            sets.join(", ")
        );
        Ok(
            c.query_row(&sql, params_from_iter(vals.iter()), map_project)
                .optional()?,
        )
    })?;

    let Some(updated) = updated else {
        return Err(ApiError::not_found("Project not found"));
    };
    Ok(Json(json!({ "data": updated })))
}

async fn delete_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM projects WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let req_limit = q.get("limit").and_then(|s| s.parse::<i64>().ok());
    let req_offset = q.get("offset").and_then(|s| s.parse::<i64>().ok());
    let (limit, offset) = clamp_pagination(req_limit, req_offset);

    if let Some(cal_id) = q_non_empty(&q, "remoteCalendarId") {
        let pending_only = q.get("pendingOnly").map(String::as_str) == Some("true");
        let pending_clause = if pending_only {
            "AND sync_state IN ('pending_create', 'pending_update')"
        } else {
            ""
        };
        let rows: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
            let mut stmt = c.prepare(&format!(
                "SELECT * FROM tasks WHERE user_id = ?1 AND remote_calendar_id = ?2 {pending_clause} ORDER BY created_at ASC LIMIT ?3 OFFSET ?4"
            ))?;
            let it = stmt.query_map(params![auth.user_id, cal_id, limit + 1, offset], |r| {
                map_task(r, false)
            })?;
            it.collect()
        })?;
        let has_more = (rows.len() as i64) > limit;
        let items: Vec<Value> = rows.into_iter().take(limit as usize).collect();
        let total = offset + items.len() as i64 + if has_more { 1 } else { 0 };
        return Ok(Json(json!({ "data": items, "total": total })));
    }

    if let Some(series_id) = q_non_empty(&q, "seriesId") {
        let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
            let total: i64 = c.query_row(
                "SELECT COUNT(*) FROM tasks WHERE user_id = ?1 AND recurring_series_id = ?2",
                params![auth.user_id, series_id],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(
                "SELECT * FROM tasks WHERE user_id = ?1 AND recurring_series_id = ?2 ORDER BY id ASC LIMIT ?3 OFFSET ?4",
            )?;
            let rows = stmt
                .query_map(params![auth.user_id, series_id, limit, offset], |r| {
                    map_task(r, false)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((rows, total))
        })?;
        return Ok(Json(json!({ "data": data, "total": total })));
    }

    if let (Some(fs), Some(fe)) = (q_non_empty(&q, "focusStart"), q_non_empty(&q, "focusEnd")) {
        let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
            let where_sql = "t.user_id = ?1 AND t.parent_id IS NULL AND ((t.is_completed = 0 AND (t.do_date <= ?2 OR t.due_date <= ?2)) OR (t.is_completed = 1 AND ((t.do_date >= ?3 AND t.do_date <= ?2) OR (t.due_date >= ?3 AND t.due_date <= ?2))))";
            let total: i64 = c.query_row(
                &format!("SELECT COUNT(*) FROM tasks t WHERE {where_sql}"),
                params![auth.user_id, fe, fs],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(&format!(
                "SELECT t.* FROM tasks t WHERE {where_sql} ORDER BY t.day_order ASC, t.id ASC LIMIT ?4 OFFSET ?5"
            ))?;
            let rows = stmt
                .query_map(params![auth.user_id, fe, fs, limit, offset], |r| {
                    map_task(r, false)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((rows, total))
        })?;
        return Ok(Json(json!({ "data": data, "total": total })));
    }

    let now_local = Local::now();
    let today_start = Local
        .from_local_datetime(&now_local.date_naive().and_hms_opt(0, 0, 0).unwrap())
        .earliest()
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now)
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();
    let today_end = Local
        .from_local_datetime(
            &now_local
                .date_naive()
                .and_hms_milli_opt(23, 59, 59, 999)
                .unwrap(),
        )
        .earliest()
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now)
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string();

    let include_subtasks = q.get("includeSubtasks").map(String::as_str) != Some("false");
    let show_completed = q.get("showCompleted").map(String::as_str) != Some("false");

    let mut where_parts: Vec<&str> = vec!["t.user_id = ?"];
    let mut vals: Vec<SqlValue> = vec![SqlValue::Text(auth.user_id.clone())];

    if !include_subtasks {
        where_parts.push("t.parent_id IS NULL");
    }
    match q.get("filter").map(String::as_str) {
        Some("today") => {
            where_parts.push("(t.do_date <= ? OR t.due_date <= ?)");
            vals.push(SqlValue::Text(today_end.clone()));
            vals.push(SqlValue::Text(today_end));
        }
        Some("p1") => {
            where_parts.push("t.priority = 1");
        }
        _ => {}
    }
    match q.get("projectId").map(String::as_str) {
        Some("inbox") => where_parts.push("t.project_id IS NULL"),
        Some("all") | None => {}
        Some(pid) => {
            where_parts.push("t.project_id = ?");
            vals.push(SqlValue::Text(pid.to_string()));
        }
    }
    if !show_completed {
        where_parts.push("(t.is_completed = 0 OR t.completed_at >= ?)");
        vals.push(SqlValue::Text(today_start));
    }

    let where_clause = where_parts.join(" AND ");
    let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM tasks t WHERE {where_clause}"),
            params_from_iter(vals.iter()),
            |r| r.get(0),
        )?;
        let (select_cols, join_clause, order_by, with_proj) = if !include_subtasks {
            (
                "t.*, p.is_archived AS project_is_archived",
                "LEFT JOIN projects p ON p.id = t.project_id",
                "t.day_order ASC, t.created_at DESC, t.id ASC",
                true,
            )
        } else {
            ("t.*", "", "t.created_at ASC, t.id ASC", false)
        };
        let mut qvals = vals.clone();
        qvals.push(SqlValue::Integer(limit));
        qvals.push(SqlValue::Integer(offset));
        let mut stmt = c.prepare(&format!(
            "SELECT {select_cols} FROM tasks t {join_clause} WHERE {where_clause} ORDER BY {order_by} LIMIT ? OFFSET ?"
        ))?;
        let rows = stmt
            .query_map(params_from_iter(qvals.iter()), |r| map_task(r, with_proj))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;

    Ok(Json(json!({ "data": data, "total": total })))
}

async fn list_subtask_summaries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let data: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = c.prepare(
            "SELECT id, parent_id, is_completed FROM tasks WHERE user_id = ?1 AND parent_id IS NOT NULL ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![auth.user_id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "parent_id": r.get::<_, String>(1)?,
                "is_completed": r.get::<_, i64>(2)? != 0,
            }))
        })?;
        rows.collect()
    })?;
    Ok(Json(json!({ "data": data })))
}

async fn list_pending_deletes(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let Some(cal_id) = q_non_empty(&q, "remoteCalendarId") else {
        return Err(ApiError::bad_request("remoteCalendarId required"));
    };
    let items: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = c.prepare(
            "SELECT id, user_id, remote_calendar_id, remote_id, etag, created_at
             FROM caldav_pending_deletes
             WHERE user_id = ?1 AND remote_calendar_id = ?2
             ORDER BY created_at ASC",
        )?;
        let rows = stmt.query_map(params![auth.user_id, cal_id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "user_id": r.get::<_, String>(1)?,
                "remote_calendar_id": r.get::<_, String>(2)?,
                "remote_id": r.get::<_, String>(3)?,
                "etag": r.get::<_, Option<String>>(4)?,
                "created_at": r.get::<_, String>(5)?,
            }))
        })?;
        rows.collect()
    })?;
    Ok(Json(json!({ "items": items })))
}

async fn enqueue_pending_deletes(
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
        state.db.with_tx(|c| -> rusqlite::Result<()> {
            for r in &rows {
                let Some(obj) = r.as_object() else { continue };
                let Some(cal_id) = json_opt_str(obj, "remote_calendar_id") else { continue };
                let Some(rem_id) = json_opt_str(obj, "remote_id") else { continue };
                let etag = json_opt_str(obj, "etag");
                c.execute(
                    "INSERT INTO caldav_pending_deletes (id, user_id, remote_calendar_id, remote_id, etag, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![new_id(), auth.user_id, cal_id, rem_id, etag, now],
                )?;
            }
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn delete_pending_delete(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM caldav_pending_deletes WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn batch_upsert_tasks(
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
                    "INSERT INTO tasks (
                      id, user_id, project_id, parent_id, content, description,
                      priority, due_date, do_date, is_evening, is_completed,
                      completed_at, day_order, recurrence, recurring_series_id,
                      reminder_days, remote_calendar_id, remote_id, etag, ics_uid,
                      sync_state, created_at, updated_at
                    ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)
                    ON CONFLICT(id) DO UPDATE SET
                      project_id = excluded.project_id,
                      content = excluded.content,
                      description = excluded.description,
                      priority = excluded.priority,
                      due_date = excluded.due_date,
                      do_date = excluded.do_date,
                      is_completed = excluded.is_completed,
                      completed_at = excluded.completed_at,
                      remote_calendar_id = excluded.remote_calendar_id,
                      remote_id = excluded.remote_id,
                      etag = excluded.etag,
                      ics_uid = excluded.ics_uid,
                      sync_state = excluded.sync_state,
                      version = tasks.version + 1,
                      updated_at = excluded.updated_at
                    WHERE tasks.user_id = excluded.user_id",
                )?;
                for r in chunk {
                    let Some(obj) = r.as_object() else { continue };
                    let id = json_opt_str(obj, "id")
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(new_id);
                    stmt.execute(params![
                        id,
                        auth.user_id,
                        json_opt_str(obj, "project_id"),
                        json_opt_str(obj, "parent_id"),
                        json_opt_str(obj, "content").unwrap_or_default(),
                        json_opt_str(obj, "description"),
                        json_i64(obj, "priority", 4),
                        json_opt_str(obj, "due_date"),
                        json_opt_str(obj, "do_date"),
                        if json_bool(obj, "is_evening", false) { 1i64 } else { 0i64 },
                        if json_bool(obj, "is_completed", false) { 1i64 } else { 0i64 },
                        json_opt_str(obj, "completed_at"),
                        json_i64(obj, "day_order", 0),
                        stringify_json_field(obj.get("recurrence")),
                        json_opt_str(obj, "recurring_series_id"),
                        json_i64(obj, "reminder_days", 127),
                        json_opt_str(obj, "remote_calendar_id"),
                        json_opt_str(obj, "remote_id"),
                        json_opt_str(obj, "etag"),
                        json_opt_str(obj, "ics_uid"),
                        json_opt_str(obj, "sync_state"),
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

async fn cas_clear_task_sync(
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
                "UPDATE tasks SET {} WHERE id = ? AND user_id = ? AND updated_at = ?",
                sets.join(", ")
            ),
            params_from_iter(vals.iter()),
        )
    })?;
    Ok(Json(json!({ "updated": changed > 0 })))
}

async fn unlink_project_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "UPDATE tasks SET remote_calendar_id = NULL, remote_id = NULL, etag = NULL, ics_uid = NULL, sync_state = NULL, updated_at = ?1
             WHERE user_id = ?2 AND project_id = ?3",
            params![now_iso(), auth.user_id, project_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn max_day_order(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let max_val: i64 = state
        .db
        .with_conn(|c| {
            c.query_row(
                "SELECT day_order FROM tasks WHERE user_id = ?1 ORDER BY day_order DESC LIMIT 1",
                params![auth.user_id],
                |r| r.get(0),
            )
            .optional()
        })?
        .unwrap_or(-1);
    Ok(Json(json!({ "maxDayOrder": max_val })))
}

async fn recurring_duplicates(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let due_date_iso = q.get("dueDateIso").cloned().unwrap_or_default();
    let project_id = q.get("projectId").filter(|s| s.as_str() != "null").cloned();
    let rows: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        if let Some(pid) = project_id {
            let mut stmt = c.prepare(
                "SELECT id, content FROM tasks WHERE user_id = ?1 AND due_date = ?2 AND is_completed = 0 AND project_id = ?3 LIMIT 500",
            )?;
            let it = stmt.query_map(params![auth.user_id, due_date_iso, pid], |r| {
                Ok(json!({ "id": r.get::<_, String>(0)?, "content": r.get::<_, Option<String>>(1)? }))
            })?;
            it.collect()
        } else {
            let mut stmt = c.prepare(
                "SELECT id, content FROM tasks WHERE user_id = ?1 AND due_date = ?2 AND is_completed = 0 AND project_id IS NULL LIMIT 500",
            )?;
            let it = stmt.query_map(params![auth.user_id, due_date_iso], |r| {
                Ok(json!({ "id": r.get::<_, String>(0)?, "content": r.get::<_, Option<String>>(1)? }))
            })?;
            it.collect()
        }
    })?;
    Ok(Json(json!({ "data": rows })))
}

fn insert_task_in_conn(
    c: &rusqlite::Connection,
    user_id: &str,
    input: &Map<String, Value>,
) -> ApiResult<Value> {
    let id = json_non_empty_str(input, "id").unwrap_or_else(new_id);
    let now = now_iso();
    let created_at = json_opt_str(input, "created_at").unwrap_or_else(|| now.clone());
    let updated_at = json_opt_str(input, "updated_at").unwrap_or(now);
    let is_completed = json_bool(input, "is_completed", false);
    let content = json_opt_str(input, "content").unwrap_or_default();
    let due_date = json_opt_str(input, "due_date");
    let do_date = json_opt_str(input, "do_date");

    let changes = c.execute(
        "INSERT INTO tasks (
           id, user_id, project_id, parent_id, content, description, priority,
           due_date, do_date, is_evening, is_completed, completed_at, day_order,
           recurrence, recurrence_settings, recurring_series_id, reminder_days,
           google_event_id, google_etag, remote_calendar_id, remote_id, etag,
           ics_uid, sync_state, created_at, updated_at
         ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25,?26)
         ON CONFLICT(id) DO NOTHING",
        params![
            id,
            user_id,
            json_opt_str(input, "project_id"),
            json_opt_str(input, "parent_id"),
            content,
            json_opt_str(input, "description"),
            json_i64(input, "priority", 4),
            due_date,
            do_date,
            if json_bool(input, "is_evening", false) { 1i64 } else { 0i64 },
            if is_completed { 1i64 } else { 0i64 },
            json_opt_str(input, "completed_at"),
            json_i64(input, "day_order", 0),
            stringify_json_field(input.get("recurrence")),
            stringify_json_field(input.get("recurrence_settings")),
            json_opt_str(input, "recurring_series_id"),
            json_i64(input, "reminder_days", 127),
            json_opt_str(input, "google_event_id"),
            json_opt_str(input, "google_etag"),
            json_opt_str(input, "remote_calendar_id"),
            json_opt_str(input, "remote_id"),
            json_opt_str(input, "etag"),
            json_opt_str(input, "ics_uid"),
            json_opt_str(input, "sync_state"),
            created_at,
            updated_at,
        ],
    )?;

    let task = c
        .query_row(
            "SELECT * FROM tasks WHERE id = ?1 AND user_id = ?2",
            params![id, user_id],
            |r| map_task(r, false),
        )
        .optional()?
        .ok_or_else(|| ApiError::Conflict(format!("Task {id} belongs to another user")))?;

    if changes > 0 {
        sync_task_notifications(
            c,
            user_id,
            &id,
            &content,
            due_date.as_deref(),
            do_date.as_deref(),
            is_completed,
        )?;
    }
    Ok(task)
}

fn update_task_in_conn(
    c: &rusqlite::Connection,
    user_id: &str,
    id: &str,
    updates: &Map<String, Value>,
    expected_ver: Option<i64>,
) -> ApiResult<Option<Value>> {
    let mut sets: Vec<String> = Vec::new();
    let mut vals: Vec<SqlValue> = Vec::new();

    for key in [
        "project_id",
        "parent_id",
        "content",
        "description",
        "priority",
        "due_date",
        "do_date",
        "completed_at",
        "day_order",
        "recurring_series_id",
        "reminder_days",
        "google_event_id",
        "google_etag",
        "remote_calendar_id",
        "remote_id",
        "etag",
        "ics_uid",
        "sync_state",
    ] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_to_sql(v));
        }
    }
    for key in ["is_evening", "is_completed"] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(json_bool_sql(v));
        }
    }
    for key in ["recurrence", "recurrence_settings"] {
        if let Some(v) = updates.get(key) {
            sets.push(format!("{key} = ?"));
            vals.push(match stringify_json_field(Some(v)) {
                Some(s) => SqlValue::Text(s),
                None => SqlValue::Null,
            });
        }
    }
    sets.push("updated_at = ?".into());
    vals.push(SqlValue::Text(
        json_opt_str(updates, "updated_at").unwrap_or_else(now_iso),
    ));
    sets.push("version = version + 1".into());

    let updated = if let Some(ev) = expected_ver {
        vals.push(SqlValue::Text(id.to_string()));
        vals.push(SqlValue::Text(user_id.to_string()));
        vals.push(SqlValue::Integer(ev));
        let sql = format!(
            "UPDATE tasks SET {} WHERE id = ? AND user_id = ? AND version = ? RETURNING *",
            sets.join(", ")
        );
        let row = c
            .query_row(&sql, params_from_iter(vals.iter()), |r| map_task(r, false))
            .optional()?;
        match row {
            Some(r) => r,
            None => {
                let current: Option<i64> = c
                    .query_row(
                        "SELECT version FROM tasks WHERE id = ?1 AND user_id = ?2",
                        params![id, user_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(actual) = current {
                    return Err(ApiError::VersionConflict {
                        entity_type: "task",
                        entity_id: id.to_string(),
                        expected_version: ev,
                        actual_version: actual,
                    });
                }
                return Err(ApiError::not_found("Task not found"));
            }
        }
    } else {
        vals.push(SqlValue::Text(id.to_string()));
        vals.push(SqlValue::Text(user_id.to_string()));
        let sql = format!(
            "UPDATE tasks SET {} WHERE id = ? AND user_id = ? RETURNING *",
            sets.join(", ")
        );
        let Some(r) = c
            .query_row(&sql, params_from_iter(vals.iter()), |r| map_task(r, false))
            .optional()?
        else {
            return Ok(None);
        };
        r
    };

    if updates.contains_key("due_date")
        || updates.contains_key("do_date")
        || updates.contains_key("is_completed")
    {
        sync_task_notifications(
            c,
            user_id,
            id,
            updated
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or(""),
            updated.get("due_date").and_then(|v| v.as_str()),
            updated.get("do_date").and_then(|v| v.as_str()),
            updated
                .get("is_completed")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        )?;
    }

    Ok(Some(updated))
}

async fn create_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let task = state
        .db
        .with_tx(|c| insert_task_in_conn(c, &auth.user_id, &input))?;
    Ok((StatusCode::CREATED, Json(json!({ "data": task }))))
}

async fn batch_create_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let items = input
        .get("tasks")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let created = state.db.with_tx(|c| -> ApiResult<Vec<Value>> {
        let mut out = Vec::with_capacity(items.len());
        for item in &items {
            if let Some(obj) = item.as_object() {
                out.push(insert_task_in_conn(c, &auth.user_id, obj)?);
            }
        }
        Ok(out)
    })?;
    Ok((StatusCode::CREATED, Json(json!({ "data": created }))))
}

async fn batch_update_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let ids: Vec<String> = input
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let updates = input
        .get("updates")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    if !ids.is_empty() {
        state.db.with_tx(|c| -> ApiResult<()> {
            for id in &ids {
                let _ = update_task_in_conn(c, &auth.user_id, id, &updates, None)?;
            }
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn batch_delete_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let ids: Vec<String> = input
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if !ids.is_empty() {
        state.db.with_tx(|c| -> rusqlite::Result<()> {
            for id in &ids {
                cancel_task_notifications(c, &auth.user_id, id)?;
            }
            for chunk in ids.chunks(500) {
                let ph = placeholders(chunk.len());
                let mut vals = Vec::with_capacity(chunk.len() + 1);
                vals.push(SqlValue::Text(auth.user_id.clone()));
                for id in chunk {
                    vals.push(SqlValue::Text(id.clone()));
                }
                c.execute(
                    &format!("DELETE FROM tasks WHERE user_id = ? AND id IN ({ph})"),
                    params_from_iter(vals.iter()),
                )?;
            }
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn move_tasks_to_inbox(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let Some(pid) = json_non_empty_str(&input, "projectId") else {
        return Err(ApiError::bad_request("projectId required"));
    };
    state.db.with_conn(|c| {
        c.execute(
            "UPDATE tasks SET project_id = NULL, updated_at = ?1 WHERE user_id = ?2 AND project_id = ?3",
            params![now_iso(), auth.user_id, pid],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn complete_task_from_notification(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let Some(task_id) = json_non_empty_str(&input, "taskId") else {
        return Err(ApiError::bad_request("taskId required"));
    };
    let mut updates = Map::new();
    updates.insert("is_completed".into(), Value::Bool(true));
    updates.insert("completed_at".into(), Value::String(now_iso()));
    let updated = state
        .db
        .with_tx(|c| update_task_in_conn(c, &auth.user_id, &task_id, &updates, None))?;
    let Some(task) = updated else {
        return Err(ApiError::not_found("Task not found"));
    };
    Ok(Json(json!({ "data": task })))
}

async fn delete_tasks_by_project(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(project_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_tx(|c| -> rusqlite::Result<()> {
        let mut stmt = c.prepare("SELECT id FROM tasks WHERE user_id = ?1 AND project_id = ?2")?;
        let ids: Vec<String> = stmt
            .query_map(params![auth.user_id, project_id], |r| r.get(0))?
            .flatten()
            .collect();
        for id in &ids {
            cancel_task_notifications(c, &auth.user_id, id)?;
        }
        c.execute(
            "DELETE FROM tasks WHERE user_id = ?1 AND project_id = ?2",
            params![auth.user_id, project_id],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_completed_tasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_tx(|c| -> rusqlite::Result<()> {
        let mut stmt = c.prepare("SELECT id FROM tasks WHERE user_id = ?1 AND is_completed = 1")?;
        let ids: Vec<String> = stmt
            .query_map(params![auth.user_id], |r| r.get(0))?
            .flatten()
            .collect();
        for id in &ids {
            cancel_task_notifications(c, &auth.user_id, id)?;
        }
        c.execute(
            "DELETE FROM tasks WHERE user_id = ?1 AND is_completed = 1",
            params![auth.user_id],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn get_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let task = state.db.with_conn(|c| {
        c.query_row(
            "SELECT * FROM tasks WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            |r| map_task(r, false),
        )
        .optional()
    })?;
    let Some(task) = task else {
        return Err(ApiError::not_found("Task not found"));
    };
    Ok(Json(json!({ "data": task })))
}

async fn list_subtasks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let ordered = q.get("ordered").map(String::as_str) == Some("true");
    let order = if ordered {
        "ORDER BY day_order ASC, created_at ASC, id ASC"
    } else {
        "ORDER BY created_at ASC, id ASC"
    };
    let rows: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        let mut stmt = c.prepare(&format!(
            "SELECT * FROM tasks WHERE user_id = ?1 AND parent_id = ?2 {order}"
        ))?;
        let it = stmt.query_map(params![auth.user_id, id], |r| map_task(r, false))?;
        it.collect()
    })?;
    Ok(Json(json!({ "data": rows })))
}

async fn update_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let expected_ver = parse_if_match(&headers)?;
    let updates = read_json_object(body).await?;
    let updated = state
        .db
        .with_tx(|c| update_task_in_conn(c, &auth.user_id, &id, &updates, expected_ver))?;
    let Some(task) = updated else {
        return Err(ApiError::not_found("Task not found"));
    };
    Ok(Json(json!({ "data": task })))
}

async fn delete_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_tx(|c| -> rusqlite::Result<()> {
        cancel_task_notifications(c, &auth.user_id, &id)?;
        c.execute(
            "DELETE FROM tasks WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )?;
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

fn map_label(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "name": row.get::<_, String>("name")?,
        "color": row.get::<_, Option<String>>("color")?,
        "created_at": row.get::<_, String>("created_at")?,
    }))
}

async fn list_labels(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (limit, offset) = clamp_pagination(
        q.get("limit").and_then(|s| s.parse().ok()),
        q.get("offset").and_then(|s| s.parse().ok()),
    );
    let (data, total) = state
        .db
        .with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
            let total: i64 = c.query_row(
                "SELECT COUNT(*) FROM labels WHERE user_id = ?1",
                params![auth.user_id],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(
            "SELECT * FROM labels WHERE user_id = ?1 ORDER BY name ASC, id ASC LIMIT ?2 OFFSET ?3",
        )?;
            let rows = stmt
                .query_map(params![auth.user_id, limit, offset], map_label)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((rows, total))
        })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn create_label(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = json_non_empty_str(&input, "id").unwrap_or_else(new_id);
    let created_at = json_opt_str(&input, "created_at").unwrap_or_else(now_iso);
    let name = json_opt_str(&input, "name").unwrap_or_default();
    let color = match input.get("color") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => Some("#D0BCFF".to_string()),
    };
    let label = state.db.with_conn(|c| -> rusqlite::Result<Value> {
        c.execute(
            "INSERT INTO labels (id, user_id, name, color, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![id, auth.user_id, name, color, created_at],
        )?;
        c.query_row(
            "SELECT * FROM labels WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_label,
        )
    })?;
    Ok((StatusCode::CREATED, Json(json!({ "data": label }))))
}

async fn update_label(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let updates = read_json_object(body).await?;
    let mut sets = Vec::new();
    let mut vals = Vec::new();
    if let Some(v) = updates.get("name") {
        sets.push("name = ?");
        vals.push(json_to_sql(v));
    }
    if let Some(v) = updates.get("color") {
        sets.push("color = ?");
        vals.push(json_to_sql(v));
    }
    if sets.is_empty() {
        return Err(ApiError::not_found("Label not found"));
    }
    vals.push(SqlValue::Text(id.clone()));
    vals.push(SqlValue::Text(auth.user_id.clone()));
    let updated = state.db.with_conn(|c| -> rusqlite::Result<Option<Value>> {
        let changes = c.execute(
            &format!(
                "UPDATE labels SET {} WHERE id = ? AND user_id = ?",
                sets.join(", ")
            ),
            params_from_iter(vals.iter()),
        )?;
        if changes == 0 {
            return Ok(None);
        }
        c.query_row(
            "SELECT * FROM labels WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_label,
        )
        .optional()
    })?;
    let Some(label) = updated else {
        return Err(ApiError::not_found("Label not found"));
    };
    Ok(Json(json!({ "data": label })))
}

async fn delete_label(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM labels WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_task_labels(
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
            "SELECT COUNT(*) FROM task_labels tl JOIN tasks t ON t.id = tl.task_id WHERE t.user_id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        )?;
        let mut stmt = c.prepare(
            "SELECT tl.task_id, tl.label_id FROM task_labels tl JOIN tasks t ON t.id = tl.task_id
             WHERE t.user_id = ?1 ORDER BY tl.task_id ASC, tl.label_id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![auth.user_id, limit, offset], |r| {
                Ok(json!({
                    "task_id": r.get::<_, String>(0)?,
                    "label_id": r.get::<_, String>(1)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn upsert_task_labels(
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
        state.db.with_tx(|c| -> rusqlite::Result<()> {
            for r in &rows {
                let Some(obj) = r.as_object() else { continue };
                let Some(tid) = json_opt_str(obj, "task_id") else { continue };
                let Some(lid) = json_opt_str(obj, "label_id") else { continue };
                let own_t: Option<i64> = c
                    .query_row(
                        "SELECT 1 FROM tasks WHERE id = ?1 AND user_id = ?2",
                        params![tid, auth.user_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let own_l: Option<i64> = c
                    .query_row(
                        "SELECT 1 FROM labels WHERE id = ?1 AND user_id = ?2",
                        params![lid, auth.user_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                if own_t.is_some() && own_l.is_some() {
                    c.execute(
                        "INSERT INTO task_labels (task_id, label_id, created_at) VALUES (?1, ?2, ?3) ON CONFLICT(task_id, label_id) DO NOTHING",
                        params![tid, lid, now],
                    )?;
                }
            }
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn delete_task_labels_query(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let mut task_id = q.get("taskId").or_else(|| q.get("task_id")).cloned();
    let mut label_id = q.get("labelId").or_else(|| q.get("label_id")).cloned();
    let is_json = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.contains("json"))
        .unwrap_or(false);
    if task_id.is_none() && is_json {
        let obj = read_json_object(body).await?;
        task_id = json_opt_str(&obj, "task_id").or_else(|| json_opt_str(&obj, "taskId"));
        label_id = json_opt_str(&obj, "label_id").or_else(|| json_opt_str(&obj, "labelId"));
    }
    let Some(tid) = task_id else {
        return Err(ApiError::bad_request("taskId required"));
    };
    state.db.with_conn(|c| -> rusqlite::Result<()> {
        if let Some(lid) = label_id {
            c.execute(
                "DELETE FROM task_labels WHERE task_id = ?1 AND label_id = ?2 AND EXISTS (SELECT 1 FROM tasks WHERE id = ?1 AND user_id = ?3)",
                params![tid, lid, auth.user_id],
            )?;
        } else {
            c.execute(
                "DELETE FROM task_labels WHERE task_id = ?1 AND EXISTS (SELECT 1 FROM tasks WHERE id = ?1 AND user_id = ?2)",
                params![tid, auth.user_id],
            )?;
        }
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn delete_task_labels_by_task(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let label_id = q.get("labelId").or_else(|| q.get("label_id")).cloned();
    state.db.with_conn(|c| -> rusqlite::Result<()> {
        if let Some(lid) = label_id {
            c.execute(
                "DELETE FROM task_labels WHERE task_id = ?1 AND label_id = ?2 AND EXISTS (SELECT 1 FROM tasks WHERE id = ?1 AND user_id = ?3)",
                params![task_id, lid, auth.user_id],
            )?;
        } else {
            c.execute(
                "DELETE FROM task_labels WHERE task_id = ?1 AND EXISTS (SELECT 1 FROM tasks WHERE id = ?1 AND user_id = ?2)",
                params![task_id, auth.user_id],
            )?;
        }
        Ok(())
    })?;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/projects", get(list_projects).post(create_project))
        .route("/projects/inbox", get(get_inbox_project))
        .route("/projects/batch-delete", post(batch_delete_projects))
        .route(
            "/projects/{id}",
            get(get_project)
                .patch(update_project)
                .delete(delete_project),
        )
        .route("/tasks", get(list_tasks).post(create_task))
        .route("/tasks/subtask-summaries", get(list_subtask_summaries))
        .route(
            "/tasks/pending-deletes",
            get(list_pending_deletes).post(enqueue_pending_deletes),
        )
        .route("/tasks/pending-deletes/{id}", delete(delete_pending_delete))
        .route("/tasks/batch-upsert", post(batch_upsert_tasks))
        .route(
            "/tasks/unlink-project/{project_id}",
            post(unlink_project_tasks),
        )
        .route("/tasks/max-day-order", get(max_day_order))
        .route("/tasks/recurring-duplicates", get(recurring_duplicates))
        .route("/tasks/batch", post(batch_create_tasks))
        .route("/tasks/batch-update", post(batch_update_tasks))
        .route("/tasks/batch-delete", post(batch_delete_tasks))
        .route("/tasks/move-to-inbox", post(move_tasks_to_inbox))
        .route("/tasks/complete", post(complete_task_from_notification))
        .route(
            "/tasks/by-project/{project_id}",
            delete(delete_tasks_by_project),
        )
        .route("/tasks/completed", delete(delete_completed_tasks))
        .route(
            "/tasks/{id}",
            get(get_task).patch(update_task).delete(delete_task),
        )
        .route("/tasks/{id}/subtasks", get(list_subtasks))
        .route("/tasks/{id}/cas-clear-sync", post(cas_clear_task_sync))
        .route("/labels", get(list_labels).post(create_label))
        .route("/labels/{id}", patch(update_label).delete(delete_label))
        .route(
            "/task-labels",
            get(list_task_labels)
                .post(upsert_task_labels)
                .delete(delete_task_labels_query),
        )
        .route("/task-labels/{task_id}", delete(delete_task_labels_by_task))
}
