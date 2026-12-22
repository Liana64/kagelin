use crate::{
    AppState,
    auth::require_user,
    db::{clamp_pagination, new_id, now_iso},
    error::{ApiError, ApiResult},
    routes::{
        json_i64, json_non_empty_str, json_opt_f64, json_opt_i64, json_opt_str, json_to_sql,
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
use rusqlite::{OptionalExtension, Row, params, params_from_iter, types::Value as SqlValue};
use serde_json::{Map, Value, json};
use std::{collections::HashMap, sync::Arc};

fn map_habit(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "user_id": row.get::<_, String>("user_id")?,
        "name": row.get::<_, Option<String>>("name")?,
        "description": row.get::<_, Option<String>>("description")?,
        "color": row.get::<_, Option<String>>("color")?.unwrap_or_else(|| "#4B6CB7".into()),
        "icon": row.get::<_, Option<String>>("icon")?,
        "created_at": row.get::<_, String>("created_at")?,
        "updated_at": row.get::<_, String>("updated_at")?,
        "archived_at": row.get::<_, Option<String>>("archived_at")?,
        "start_date": row.get::<_, Option<String>>("start_date")?,
        "sort_order": row.get::<_, i64>("sort_order").unwrap_or(0),
        "habit_type": row.get::<_, Option<String>>("habit_type")?.unwrap_or_else(|| "boolean".into()),
        "frequency_count": row.get::<_, Option<i64>>("frequency_count")?.unwrap_or(1),
        "frequency_days": row.get::<_, Option<i64>>("frequency_days")?,
        "frequency_period": row.get::<_, Option<String>>("frequency_period")?,
        "target_type": row.get::<_, Option<String>>("target_type")?,
        "target_value": row.get::<_, Option<f64>>("target_value")?,
        "unit": row.get::<_, Option<String>>("unit")?,
        "question": row.get::<_, Option<String>>("question")?,
        "reminder_time": row.get::<_, Option<String>>("reminder_time")?,
        "reminder_days": row.get::<_, Option<i64>>("reminder_days")?.unwrap_or(127),
        "source_uuid": row.get::<_, Option<String>>("source_uuid")?,
        "version": row.get::<_, i64>("version").unwrap_or(1),
    }))
}

fn map_habit_entry(row: &Row<'_>) -> rusqlite::Result<Value> {
    Ok(json!({
        "id": row.get::<_, String>("id")?,
        "habit_id": row.get::<_, String>("habit_id")?,
        "date": row.get::<_, String>("date")?,
        "value": row.get::<_, f64>("value").unwrap_or(1.0),
        "notes": row.get::<_, Option<String>>("notes")?,
        "created_at": row.get::<_, String>("created_at")?,
    }))
}

fn upsert_habit_entry_in_conn(
    c: &rusqlite::Connection,
    user_id: &str,
    input: &Map<String, Value>,
) -> ApiResult<Value> {
    let habit_id = json_opt_str(input, "habit_id").unwrap_or_default();
    let date = json_opt_str(input, "date").unwrap_or_default();
    let own: Option<i64> = c
        .query_row(
            "SELECT 1 FROM habits WHERE id = ?1 AND user_id = ?2",
            params![habit_id, user_id],
            |r| r.get(0),
        )
        .optional()?;
    if own.is_none() {
        return Err(ApiError::not_found("Habit not found"));
    }

    let existing: Option<(String, Option<String>)> = c
        .query_row(
            "SELECT id, notes FROM habit_entries WHERE habit_id = ?1 AND date = ?2",
            params![habit_id, date],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;

    let val = json_opt_f64(input, "value").unwrap_or(1.0);

    if let Some((existing_id, existing_notes)) = existing {
        if let Some(req_id) = json_opt_str(input, "id") {
            if req_id != existing_id {
                return Err(ApiError::Conflict("habit_entries.id cannot change".into()));
            }
        }
        let notes = if input.contains_key("notes") {
            json_opt_str(input, "notes")
        } else {
            existing_notes
        };
        c.execute(
            "UPDATE habit_entries SET value = ?1, notes = ?2 WHERE id = ?3",
            params![val, notes, existing_id],
        )?;
        return Ok(c.query_row(
            "SELECT * FROM habit_entries WHERE id = ?1",
            params![existing_id],
            map_habit_entry,
        )?);
    }

    let id = json_opt_str(input, "id").unwrap_or_else(new_id);
    let created_at = json_opt_str(input, "created_at").unwrap_or_else(now_iso);
    let notes = json_opt_str(input, "notes");
    c.execute(
        "INSERT INTO habit_entries (id, habit_id, date, value, notes, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![id, habit_id, date, val, notes, created_at],
    )?;
    Ok(c.query_row(
        "SELECT * FROM habit_entries WHERE id = ?1",
        params![id],
        map_habit_entry,
    )?)
}

async fn list_habits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (limit, offset) = clamp_pagination(
        q.get("limit").and_then(|s| s.parse().ok()),
        q.get("offset").and_then(|s| s.parse().ok()),
    );
    let include_archived = q.get("includeArchived").map(String::as_str) == Some("true");
    let ordered = q.get("ordered").map(String::as_str) != Some("false");

    let where_clause = if include_archived {
        "user_id = ?1"
    } else {
        "user_id = ?1 AND archived_at IS NULL"
    };
    let order_by = if ordered {
        "ORDER BY sort_order ASC, created_at ASC, id ASC"
    } else {
        "ORDER BY created_at ASC, id ASC"
    };

    let (data, total) = state
        .db
        .with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
            let total: i64 = c.query_row(
                &format!("SELECT COUNT(*) FROM habits WHERE {where_clause}"),
                params![auth.user_id],
                |r| r.get(0),
            )?;
            let mut stmt = c.prepare(&format!(
                "SELECT * FROM habits WHERE {where_clause} {order_by} LIMIT ?2 OFFSET ?3"
            ))?;
            let rows = stmt
                .query_map(params![auth.user_id, limit, offset], map_habit)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok((rows, total))
        })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn max_sort_order(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let max_val: i64 = state
        .db
        .with_conn(|c| {
            c.query_row(
                "SELECT sort_order FROM habits WHERE user_id = ?1 ORDER BY sort_order DESC LIMIT 1",
                params![auth.user_id],
                |r| r.get(0),
            )
            .optional()
        })?
        .unwrap_or(-1);
    Ok(Json(json!({ "maxSortOrder": max_val })))
}

async fn reorder_habits(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let updates = input
        .get("updates")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !updates.is_empty() {
        let now = now_iso();
        state.db.with_tx(|c| -> rusqlite::Result<()> {
            for item in &updates {
                let Some(obj) = item.as_object() else { continue };
                let Some(id) = json_opt_str(obj, "id") else { continue };
                let sort_order = json_i64(obj, "sort_order", 0);
                c.execute(
                    "UPDATE habits SET sort_order = ?1, updated_at = ?2 WHERE id = ?3 AND user_id = ?4",
                    params![sort_order, now, id, auth.user_id],
                )?;
            }
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn record_habit_entry_action(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let habit_id = json_non_empty_str(&input, "habitId");
    let date = json_non_empty_str(&input, "date");
    let state_str = json_non_empty_str(&input, "state");

    let (Some(habit_id), Some(date), Some(st)) = (habit_id, date, state_str) else {
        return Err(ApiError::bad_request(
            "habitId, date, and valid state ('done' | 'skipped') required",
        ));
    };
    if st != "done" && st != "skipped" && st != "skip" {
        return Err(ApiError::bad_request(
            "habitId, date, and valid state ('done' | 'skipped') required",
        ));
    }

    let entry = state.db.with_tx(|c| -> ApiResult<Value> {
        let habit_type: Option<String> = c
            .query_row(
                "SELECT habit_type FROM habits WHERE id = ?1 AND user_id = ?2",
                params![habit_id, auth.user_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(ht) = habit_type else {
            return Err(ApiError::not_found("Habit not found"));
        };
        let is_skip = st == "skipped" || st == "skip";
        if !is_skip && ht == "measurable" {
            return Err(ApiError::bad_request(
                "done is not valid for measurable habits",
            ));
        }
        let mut entry_input = Map::new();
        entry_input.insert("habit_id".into(), Value::String(habit_id));
        entry_input.insert("date".into(), Value::String(date));
        entry_input.insert("value".into(), json!(if is_skip { -2.0 } else { 1.0 }));
        upsert_habit_entry_in_conn(c, &auth.user_id, &entry_input)
    })?;

    Ok(Json(json!({ "success": true, "data": entry })))
}

async fn create_habit(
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
    let freq_count = if input.contains_key("frequency_count") {
        json_opt_i64(&input, "frequency_count")
    } else {
        Some(1)
    };

    let habit = state.db.with_conn(|c| -> ApiResult<Value> {
        c.execute(
            "INSERT INTO habits (
               id, user_id, name, description, color, icon, start_date, sort_order,
               created_at, updated_at, archived_at, source_uuid, question,
               reminder_time, reminder_days, habit_type, frequency_count,
               frequency_days, frequency_period, target_type, target_value, unit
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)
             ON CONFLICT(id) DO NOTHING",
            params![
                id,
                auth.user_id,
                json_opt_str(&input, "name").unwrap_or_default(),
                json_opt_str(&input, "description"),
                json_opt_str(&input, "color").unwrap_or_else(|| "#4B6CB7".into()),
                json_opt_str(&input, "icon"),
                json_opt_str(&input, "start_date"),
                json_i64(&input, "sort_order", 0),
                created_at,
                updated_at,
                json_opt_str(&input, "archived_at"),
                json_opt_str(&input, "source_uuid"),
                json_opt_str(&input, "question"),
                json_opt_str(&input, "reminder_time"),
                json_i64(&input, "reminder_days", 127),
                json_opt_str(&input, "habit_type").unwrap_or_else(|| "boolean".into()),
                freq_count,
                json_opt_i64(&input, "frequency_days"),
                json_opt_str(&input, "frequency_period"),
                json_opt_str(&input, "target_type"),
                json_opt_f64(&input, "target_value"),
                json_opt_str(&input, "unit"),
            ],
        )?;
        c.query_row(
            "SELECT * FROM habits WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
            map_habit,
        )
        .optional()?
        .ok_or_else(|| ApiError::Conflict(format!("Habit {id} belongs to another user")))
    })?;

    Ok((StatusCode::CREATED, Json(json!({ "data": habit }))))
}

async fn update_habit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let expected_ver = parse_if_match(&headers)?;
    let mut updates = read_json_object(body).await?;

    let updated = state.db.with_conn(|c| -> ApiResult<Option<Value>> {
        let existing_fp: Option<Option<String>> = c
            .query_row(
                "SELECT frequency_period FROM habits WHERE id = ?1 AND user_id = ?2",
                params![id, auth.user_id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(existing_period) = existing_fp else {
            return Err(ApiError::not_found("Habit not found"));
        };

        if let Some(new_period) = json_opt_str(&updates, "frequency_period") {
            if !updates.contains_key("frequency_days")
                && existing_period.as_deref().is_some()
                && existing_period.as_deref() != Some(new_period.as_str())
            {
                let days = match new_period.as_str() {
                    "week" => 7,
                    "month" => 30,
                    _ => 1,
                };
                updates.insert("frequency_days".into(), json!(days));
            }
        }

        let mut sets = Vec::new();
        let mut vals = Vec::new();
        for key in [
            "name",
            "description",
            "color",
            "icon",
            "start_date",
            "sort_order",
            "archived_at",
            "source_uuid",
            "question",
            "reminder_time",
            "reminder_days",
            "habit_type",
            "frequency_count",
            "frequency_days",
            "frequency_period",
            "target_type",
            "target_value",
            "unit",
        ] {
            if let Some(v) = updates.get(key) {
                sets.push(format!("{key} = ?"));
                vals.push(json_to_sql(v));
            }
        }
        sets.push("updated_at = ?".into());
        vals.push(SqlValue::Text(
            json_opt_str(&updates, "updated_at").unwrap_or_else(now_iso),
        ));
        sets.push("version = version + 1".into());

        if let Some(ev) = expected_ver {
            vals.push(SqlValue::Text(id.clone()));
            vals.push(SqlValue::Text(auth.user_id.clone()));
            vals.push(SqlValue::Integer(ev));
            let sql = format!(
                "UPDATE habits SET {} WHERE id = ? AND user_id = ? AND version = ? RETURNING *",
                sets.join(", ")
            );
            let row = c
                .query_row(&sql, params_from_iter(vals.iter()), map_habit)
                .optional()?;
            if let Some(r) = row {
                return Ok(Some(r));
            }
            let current: Option<i64> = c
                .query_row(
                    "SELECT version FROM habits WHERE id = ?1 AND user_id = ?2",
                    params![id, auth.user_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(actual) = current {
                return Err(ApiError::VersionConflict {
                    entity_type: "habit",
                    entity_id: id,
                    expected_version: ev,
                    actual_version: actual,
                });
            }
            return Err(ApiError::not_found("Habit not found"));
        }

        vals.push(SqlValue::Text(id.clone()));
        vals.push(SqlValue::Text(auth.user_id.clone()));
        let sql = format!(
            "UPDATE habits SET {} WHERE id = ? AND user_id = ? RETURNING *",
            sets.join(", ")
        );
        Ok(c.query_row(&sql, params_from_iter(vals.iter()), map_habit)
            .optional()?)
    })?;

    let Some(habit) = updated else {
        return Err(ApiError::not_found("Habit not found"));
    };
    Ok(Json(json!({ "data": habit })))
}

async fn delete_habit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM habits WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_habit_entries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (limit, offset) = clamp_pagination(
        q.get("limit").and_then(|s| s.parse().ok()),
        q.get("offset").and_then(|s| s.parse().ok()),
    );
    let habit_ids: Option<Vec<String>> = q.get("habitIds").map(|raw| {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect()
    });
    if let Some(ref ids) = habit_ids {
        if ids.is_empty() {
            return Ok(Json(json!({ "data": [], "total": 0 })));
        }
    }

    let (data, total) = state.db.with_conn(|c| -> rusqlite::Result<(Vec<Value>, i64)> {
        let mut vals = vec![SqlValue::Text(auth.user_id.clone())];
        let where_clause = if let Some(ref ids) = habit_ids {
            for id in ids {
                vals.push(SqlValue::Text(id.clone()));
            }
            format!("h.user_id = ? AND e.habit_id IN ({})", placeholders(ids.len()))
        } else {
            "h.user_id = ?".to_string()
        };
        let total: i64 = c.query_row(
            &format!("SELECT COUNT(*) FROM habit_entries e JOIN habits h ON h.id = e.habit_id WHERE {where_clause}"),
            params_from_iter(vals.iter()),
            |r| r.get(0),
        )?;
        let mut qvals = vals;
        qvals.push(SqlValue::Integer(limit));
        qvals.push(SqlValue::Integer(offset));
        let mut stmt = c.prepare(&format!(
            "SELECT e.* FROM habit_entries e JOIN habits h ON h.id = e.habit_id WHERE {where_clause} ORDER BY e.date ASC, e.id ASC LIMIT ? OFFSET ?"
        ))?;
        let rows = stmt
            .query_map(params_from_iter(qvals.iter()), map_habit_entry)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn find_habit_entry_id(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = match (
        json_opt_str(&input, "habitId"),
        json_opt_str(&input, "date"),
    ) {
        (Some(hid), Some(date)) => state.db.with_conn(|c| {
            c.query_row(
                "SELECT e.id FROM habit_entries e JOIN habits h ON h.id = e.habit_id
                 WHERE h.user_id = ?1 AND e.habit_id = ?2 AND e.date = ?3",
                params![auth.user_id, hid, date],
                |r| r.get::<_, String>(0),
            )
            .optional()
        })?,
        _ => None,
    };
    Ok(Json(json!({ "id": id })))
}

async fn find_habit_entry_ids(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let habit_ids: Vec<String> = input
        .get("habitIds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let dates: Vec<String> = input
        .get("dates")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    if habit_ids.is_empty() || dates.is_empty() {
        return Ok(Json(json!({ "data": [] })));
    }
    let rows: Vec<Value> = state.db.with_conn(|c| -> rusqlite::Result<Vec<Value>> {
        let mut vals = vec![SqlValue::Text(auth.user_id.clone())];
        for h in &habit_ids {
            vals.push(SqlValue::Text(h.clone()));
        }
        for d in &dates {
            vals.push(SqlValue::Text(d.clone()));
        }
        let mut stmt = c.prepare(&format!(
            "SELECT e.id, e.habit_id, e.date FROM habit_entries e JOIN habits h ON h.id = e.habit_id
             WHERE h.user_id = ? AND e.habit_id IN ({}) AND e.date IN ({})",
            placeholders(habit_ids.len()),
            placeholders(dates.len())
        ))?;
        let it = stmt.query_map(params_from_iter(vals.iter()), |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "habit_id": r.get::<_, String>(1)?,
                "date": r.get::<_, String>(2)?,
            }))
        })?;
        it.collect()
    })?;
    Ok(Json(json!({ "data": rows })))
}

async fn upsert_habit_entries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    if let Some(inputs) = input.get("inputs").and_then(|v| v.as_array()) {
        let mode = json_opt_str(&input, "mode");
        let now = now_iso();
        state.db.with_tx(|c| -> ApiResult<()> {
            if mode.as_deref() == Some("insert") {
                for item in inputs {
                    let Some(obj) = item.as_object() else { continue };
                    let hid = json_opt_str(obj, "habit_id").unwrap_or_default();
                    let own: Option<i64> = c
                        .query_row(
                            "SELECT 1 FROM habits WHERE id = ?1 AND user_id = ?2",
                            params![hid, auth.user_id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    if own.is_none() {
                        return Err(ApiError::not_found("Habit not found"));
                    }
                    c.execute(
                        "INSERT INTO habit_entries (id, habit_id, date, value, notes, created_at) VALUES (?1,?2,?3,?4,?5,?6)",
                        params![
                            json_opt_str(obj, "id").unwrap_or_else(new_id),
                            hid,
                            json_opt_str(obj, "date").unwrap_or_default(),
                            json_opt_f64(obj, "value").unwrap_or(1.0),
                            json_opt_str(obj, "notes"),
                            json_opt_str(obj, "created_at").unwrap_or_else(|| now.clone()),
                        ],
                    )?;
                }
            } else {
                for item in inputs {
                    if let Some(obj) = item.as_object() {
                        let _ = upsert_habit_entry_in_conn(c, &auth.user_id, obj)?;
                    }
                }
            }
            Ok(())
        })?;
        return Ok(Json(json!({ "ok": true })));
    }
    let entry = state
        .db
        .with_tx(|c| upsert_habit_entry_in_conn(c, &auth.user_id, &input))?;
    Ok(Json(json!({ "data": entry })))
}

async fn delete_rest_habit_entries(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let habit_ids: Vec<String> = input
        .get("habitIds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let dates: Vec<String> = input
        .get("dates")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let rest_val = json_opt_f64(&input, "restValue").unwrap_or(-3.0);
    if !habit_ids.is_empty() && !dates.is_empty() {
        state.db.with_conn(|c| -> rusqlite::Result<()> {
            let mut vals = Vec::new();
            for h in &habit_ids {
                vals.push(SqlValue::Text(h.clone()));
            }
            for d in &dates {
                vals.push(SqlValue::Text(d.clone()));
            }
            vals.push(SqlValue::Real(rest_val));
            vals.push(SqlValue::Text(auth.user_id.clone()));
            c.execute(
                &format!(
                    "DELETE FROM habit_entries WHERE habit_id IN ({}) AND date IN ({}) AND value = ? AND EXISTS (SELECT 1 FROM habits WHERE id = habit_entries.habit_id AND user_id = ?)",
                    placeholders(habit_ids.len()),
                    placeholders(dates.len())
                ),
                params_from_iter(vals.iter()),
            )?;
            Ok(())
        })?;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn delete_habit_entry(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    let (Some(hid), Some(date)) = (q_non_empty(&q, "habitId"), q_non_empty(&q, "date")) else {
        return Err(ApiError::bad_request("habitId and date required"));
    };
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM habit_entries WHERE habit_id = ?1 AND date = ?2 AND EXISTS (SELECT 1 FROM habits WHERE id = ?1 AND user_id = ?3)",
            params![hid, date, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

async fn list_habit_imports(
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
            "SELECT COUNT(*) FROM habit_imports WHERE user_id = ?1",
            params![auth.user_id],
            |r| r.get(0),
        )?;
        let mut stmt = c.prepare(
            "SELECT id, user_id, source_app, file_name, raw, created_at FROM habit_imports WHERE user_id = ?1 ORDER BY created_at ASC, id ASC LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt
            .query_map(params![auth.user_id, limit, offset], |r| {
                Ok(json!({
                    "id": r.get::<_, String>(0)?,
                    "user_id": r.get::<_, String>(1)?,
                    "source_app": r.get::<_, String>(2)?,
                    "file_name": r.get::<_, Option<String>>(3)?,
                    "raw": parse_json_col(r.get::<_, Option<String>>(4)?, json!({})),
                    "created_at": r.get::<_, String>(5)?,
                }))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok((rows, total))
    })?;
    Ok(Json(json!({ "data": data, "total": total })))
}

async fn create_habit_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let auth = require_user(&state.db, &headers)?;
    let input = read_json_object(body).await?;
    let id = json_non_empty_str(&input, "id").unwrap_or_else(new_id);
    let raw = stringify_json_field(input.get("raw")).unwrap_or_else(|| "{}".into());
    state.db.with_conn(|c| {
        c.execute(
            "INSERT INTO habit_imports (id, user_id, source_app, file_name, raw, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                auth.user_id,
                json_opt_str(&input, "source_app").unwrap_or_else(|| "uhabits".into()),
                json_opt_str(&input, "file_name"),
                raw,
                json_opt_str(&input, "created_at").unwrap_or_else(now_iso),
            ],
        )
    })?;
    Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
}

async fn delete_habit_import(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = require_user(&state.db, &headers)?;
    state.db.with_conn(|c| {
        c.execute(
            "DELETE FROM habit_imports WHERE id = ?1 AND user_id = ?2",
            params![id, auth.user_id],
        )
    })?;
    Ok(Json(json!({ "ok": true })))
}

pub fn router() -> Router<Arc<AppState>> {
    Router::new()
        .route("/habits", get(list_habits).post(create_habit))
        .route("/habits/max-sort-order", get(max_sort_order))
        .route("/habits/reorder", post(reorder_habits))
        .route("/habits/entry", post(record_habit_entry_action))
        .route("/habits/{id}", patch(update_habit).delete(delete_habit))
        .route(
            "/habit-entries",
            get(list_habit_entries)
                .post(upsert_habit_entries)
                .delete(delete_habit_entry),
        )
        .route("/habit-entries/find-id", post(find_habit_entry_id))
        .route("/habit-entries/find-ids", post(find_habit_entry_ids))
        .route(
            "/habit-entries/delete-rest",
            post(delete_rest_habit_entries),
        )
        .route(
            "/habit-imports",
            get(list_habit_imports).post(create_habit_import),
        )
        .route("/habit-imports/{id}", delete(delete_habit_import))
}
