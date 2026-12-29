use std::path::Path;
use std::sync::Mutex;

use cyberforge_core::common::iso_now;
use cyberforge_core::{
    build_skill_tree, command_catalog, curriculum_levels, kali_tool_docs, mission_catalog,
    CatalogsPayload, CyberForgeEngine, HydratedPayload, MutationPayload, CYBERFORGE_VERSION,
};
use serde_json::{json, Value};

use crate::db::{CyberForgeDatabase, StorageError};

pub struct ManagerInner {
    pub engine: CyberForgeEngine,
    pub db: CyberForgeDatabase,
}

impl ManagerInner {
    pub fn persist(&mut self) -> Result<(), StorageError> {
        self.db.save_state(self.engine.get_state())
    }

    pub fn mutation_payload(&self) -> MutationPayload {
        let state = self.engine.get_state().clone();
        let skill_tree = build_skill_tree(&state);
        MutationPayload { state, skill_tree }
    }

    pub fn full_payload(&self) -> HydratedPayload {
        let state = self.engine.get_state().clone();
        let skill_tree = build_skill_tree(&state);
        HydratedPayload {
            state,
            skill_tree,
            catalogs: CatalogsPayload {
                commands_count: command_catalog().len(),
                missions: mission_catalog().to_vec(),
                curriculum: curriculum_levels().to_vec(),
                tools: kali_tool_docs().to_vec(),
            },
        }
    }

    pub fn export_progress_json(&self) -> Value {
        let state = self.engine.get_state();
        json!({
            "exportedAt": iso_now(),
            "product": format!("CyberForge v{CYBERFORGE_VERSION}"),
            "progression": state.progression,
            "settings": state.settings,
        })
    }
}

pub struct StateManager {
    inner: Mutex<ManagerInner>,
}

impl StateManager {
    pub fn open(db_path: &Path) -> Result<Self, StorageError> {
        let mut db = CyberForgeDatabase::open(db_path)?;
        let hydrated = db.load_state()?;
        let is_new = hydrated.is_none();
        let engine = match hydrated {
            Some(st) => CyberForgeEngine::from_state(st),
            None => CyberForgeEngine::new(),
        };
        if is_new {
            db.save_state(engine.get_state())?;
        }
        Ok(Self {
            inner: Mutex::new(ManagerInner { engine, db }),
        })
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        let mut db = CyberForgeDatabase::open_in_memory()?;
        let engine = CyberForgeEngine::new();
        db.save_state(engine.get_state())?;
        Ok(Self {
            inner: Mutex::new(ManagerInner { engine, db }),
        })
    }

    pub fn with_lock<R>(&self, f: impl FnOnce(&mut ManagerInner) -> R) -> R {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut guard)
    }

    pub fn close(&self) {
        self.with_lock(|m| m.db.close());
    }
}
