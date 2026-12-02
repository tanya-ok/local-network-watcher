//! Local incident cases. This stores user-created investigations separately from learned history.
use crate::control::data_dir;
use crate::history::Marker;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

const MAX_CASES: usize = 200;
const MAX_OBSERVATIONS: usize = 500;

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub at: u64,
    pub process: String,
    pub pid: u32,
    pub protocol: String,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub received_bytes: Option<u64>,
    pub sent_bytes: Option<u64>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessEvidence {
    pub captured_at: u64,
    pub pid: u32,
    pub ppid: u32,
    pub user: String,
    pub executable: String,
    pub signature: String,
    pub started: String,
    pub parents: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Case {
    pub id: String,
    pub status: String,
    pub created_at: u64,
    pub updated_at: u64,
    pub marker: Marker,
    pub process: Option<ProcessEvidence>,
    pub observations: Vec<Observation>,
    pub notes: Vec<Note>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Note {
    pub at: u64,
    pub text: String,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Store {
    #[serde(default)]
    cases: Vec<Case>,
}

impl Store {
    fn path() -> std::path::PathBuf {
        data_dir().join("investigations.json")
    }
    pub fn load() -> Self {
        fs::read(Self::path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }
    pub fn save(&self) -> std::io::Result<()> {
        let dir = data_dir();
        fs::create_dir_all(&dir)?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        let p = Self::path();
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(p)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(&serde_json::to_vec_pretty(self)?)
    }
    pub fn list(&self) -> &[Case] {
        &self.cases
    }
    pub fn find_marker(&self, key: &str) -> Option<&Case> {
        self.cases.iter().find(|c| c.marker.key == key)
    }
    pub fn create(
        &mut self,
        marker: Marker,
        process: Option<ProcessEvidence>,
        observations: Vec<Observation>,
        now: u64,
    ) -> Result<String, ()> {
        if let Some(c) = self.find_marker(&marker.key) {
            return Ok(c.id.clone());
        }
        if self.cases.len() >= MAX_CASES {
            return Err(());
        }
        let id = format!("case-{now}-{}", self.cases.len());
        self.cases.insert(
            0,
            Case {
                id: id.clone(),
                status: "needs-review".into(),
                created_at: now,
                updated_at: now,
                marker,
                process,
                observations: observations.into_iter().take(MAX_OBSERVATIONS).collect(),
                notes: vec![],
            },
        );
        Ok(id)
    }
    pub fn update(&mut self, id: &str, status: Option<&str>, note: Option<&str>, now: u64) -> bool {
        let Some(c) = self.cases.iter_mut().find(|c| c.id == id) else {
            return false;
        };
        if let Some(s) = status {
            if !["needs-review", "watching", "resolved"].contains(&s) {
                return false;
            }
            c.status = s.into()
        }
        if let Some(n) = note {
            let n = n.trim();
            if n.is_empty() || n.len() > 2000 || c.notes.len() >= 200 {
                return false;
            }
            c.notes.push(Note {
                at: now,
                text: n.into(),
            })
        }
        c.updated_at = now;
        true
    }
    pub fn observe(&mut self, rows: &[crate::collector::Connection], now: u64) -> bool {
        let mut changed = false;
        for c in self.cases.iter_mut().filter(|c| c.status == "watching") {
            let Some(ip) = c.marker.ip.as_deref() else {
                continue;
            };
            for r in rows.iter().filter(|r| {
                r.remote.contains(ip) && (c.marker.app == r.process || c.marker.app == "unknown")
            }) {
                let same = c
                    .observations
                    .iter()
                    .rev()
                    .take_while(|o| now.saturating_sub(o.at) < 30_000)
                    .any(|o| o.pid == r.pid && o.remote == r.remote);
                if same {
                    continue;
                }
                if c.observations.len() >= MAX_OBSERVATIONS {
                    continue;
                }
                c.observations.push(Observation {
                    at: now,
                    process: r.process.clone(),
                    pid: r.pid,
                    protocol: r.protocol.clone(),
                    local: r.local.clone(),
                    remote: r.remote.clone(),
                    state: r.state.clone(),
                    received_bytes: r.received_bytes,
                    sent_bytes: r.sent_bytes,
                });
                c.updated_at = now;
                changed = true;
            }
        }
        changed
    }
}
