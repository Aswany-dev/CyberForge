use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

pub const DEFAULT_WINDOW_WIDTH: u32 = 1440;
pub const DEFAULT_WINDOW_HEIGHT: u32 = 900;
pub const MIN_WINDOW_WIDTH: u32 = 1024;
pub const MIN_WINDOW_HEIGHT: u32 = 680;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WindowState {
    pub width: u32,
    pub height: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<i32>,
    #[serde(default)]
    pub is_maximized: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct DisplayWorkArea {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

pub fn sanitize_window_state(
    raw: Option<&WindowState>,
    work_areas: &[DisplayWorkArea],
) -> WindowState {
    let primary = work_areas.first().copied().unwrap_or(DisplayWorkArea {
        x: 0,
        y: 0,
        width: DEFAULT_WINDOW_WIDTH,
        height: DEFAULT_WINDOW_HEIGHT,
    });
    let clamped_default_w = DEFAULT_WINDOW_WIDTH.min(primary.width.max(MIN_WINDOW_WIDTH));
    let clamped_default_h = DEFAULT_WINDOW_HEIGHT.min(primary.height.max(MIN_WINDOW_HEIGHT));

    let width = raw
        .map(|r| r.width.clamp(MIN_WINDOW_WIDTH, primary.width.max(MIN_WINDOW_WIDTH)))
        .unwrap_or(clamped_default_w);
    let height = raw
        .map(|r| r.height.clamp(MIN_WINDOW_HEIGHT, primary.height.max(MIN_WINDOW_HEIGHT)))
        .unwrap_or(clamped_default_h);
    let is_maximized = raw.map(|r| r.is_maximized).unwrap_or(false);

    if let Some(r) = raw {
        if let (Some(rx), Some(ry)) = (r.x, r.y) {
            let visible = work_areas.iter().any(|area| {
                rx + 100 >= area.x
                    && rx < area.x + area.width as i32 - 80
                    && ry + 40 >= area.y
                    && ry < area.y + area.height as i32 - 60
            });
            if visible {
                return WindowState {
                    width,
                    height,
                    x: Some(rx),
                    y: Some(ry),
                    is_maximized,
                };
            }
        }
    }

    WindowState {
        width,
        height,
        x: None,
        y: None,
        is_maximized,
    }
}

pub fn load_window_state(path: &Path, work_areas: &[DisplayWorkArea]) -> WindowState {
    let raw = fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str::<WindowState>(&s).ok());
    sanitize_window_state(raw.as_ref(), work_areas)
}

pub fn save_window_state(path: &Path, state: &WindowState) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string_pretty(state) {
        let _ = fs::write(path, json);
    }
}
