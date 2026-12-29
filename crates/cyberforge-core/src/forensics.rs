use crate::common::{iso_now, make_id};
use crate::events::{emit_soc_event, SocEventInput};
use crate::types::{
    CustodyLogEntry, ForensicHashes, ForensicReport, ForensicReportInput, Severity,
    SimulationState, SocCategory,
};

pub fn collect_evidence_item(
    state: &mut SimulationState,
    case_id: &str,
    evidence_id: &str,
    note: Option<&str>,
) -> Result<(), String> {
    let actor = if state.settings.learner_name.is_empty() {
        "CyberForge Analyst".to_string()
    } else {
        state.settings.learner_name.clone()
    };
    let note_str = note
        .unwrap_or("Preserved into read-only evidence bag with SHA-256 verification.")
        .to_string();

    let (env_id, case_code, item_host_id, item_name, item_path, item_sha256, newly_collected) = {
        let Some(c) = state.forensic_cases.get_mut(case_id) else {
            return Err("Forensic case not found.".into());
        };
        let Some(item) = c.evidence_items.iter().find(|e| e.id == evidence_id).cloned() else {
            return Err("Evidence item not found.".into());
        };
        let is_new = !c.collected_evidence_ids.iter().any(|x| x == evidence_id);
        if is_new {
            c.collected_evidence_ids.push(evidence_id.to_string());
            c.custody_log.insert(
                0,
                CustodyLogEntry {
                    id: make_id("coc"),
                    evidence_id: item.id.clone(),
                    evidence_name: item.name.clone(),
                    action: "collected".into(),
                    actor,
                    timestamp: iso_now(),
                    sha256: item.sha256.clone(),
                    note: note_str,
                },
            );
        }
        (
            c.env_id,
            c.code.clone(),
            item.host_id,
            item.name,
            item.path,
            item.sha256,
            is_new,
        )
    };

    if newly_collected {
        let short_sha: String = item_sha256.chars().take(16).collect();
        emit_soc_event(
            state,
            SocEventInput {
                env_id,
                source_ip: "10.42.0.5".into(),
                dest_ip: "10.42.0.50".into(),
                dest_port: None,
                protocol: "DFIR",
                host_id: item_host_id,
                category: SocCategory::Forensics,
                event_type: "EVIDENCE_COLLECTED",
                severity: Severity::Info,
                summary: format!("Evidence collected ({case_code}): {item_name}"),
                raw_log: format!(
                    "CHAIN_OF_CUSTODY case={case_code} file={item_path} sha256={short_sha}..."
                ),
                suspicious: false,
            },
        );
    }
    Ok(())
}

pub fn hash_evidence_item(
    state: &mut SimulationState,
    case_id: &str,
    evidence_id: &str,
) -> Option<ForensicHashes> {
    let actor = if state.settings.learner_name.is_empty() {
        "CyberForge Analyst".to_string()
    } else {
        state.settings.learner_name.clone()
    };
    let c = state.forensic_cases.get_mut(case_id)?;
    let item = c.evidence_items.iter().find(|e| e.id == evidence_id)?.clone();
    c.custody_log.insert(
        0,
        CustodyLogEntry {
            id: make_id("coc"),
            evidence_id: item.id,
            evidence_name: item.name,
            action: "hashed".into(),
            actor,
            timestamp: iso_now(),
            sha256: item.sha256.clone(),
            note: "Integrity checksum calculated during forensic examination.".into(),
        },
    );
    Some(ForensicHashes {
        sha256: item.sha256,
        md5: item.md5,
    })
}

pub fn toggle_timeline_flag(state: &mut SimulationState, case_id: &str, entry_id: &str) -> bool {
    let Some(c) = state.forensic_cases.get_mut(case_id) else {
        return false;
    };
    let Some(entry) = c.timeline.iter_mut().find(|t| t.id == entry_id) else {
        return false;
    };
    entry.flagged_by_user = !entry.flagged_by_user;
    true
}

pub fn submit_forensic_report(
    state: &mut SimulationState,
    case_id: &str,
    payload: ForensicReportInput,
) -> Option<ForensicReport> {
    let c = state.forensic_cases.get_mut(case_id)?;
    let combined = format!(
        "{} {} {} {} {}",
        payload.executive_summary,
        payload.root_cause,
        payload.impact_assessment,
        payload.containment_actions,
        payload.prevention_recommendations
    )
    .to_ascii_lowercase();

    let matched_keywords: Vec<&String> = c
        .expected_keywords
        .iter()
        .filter(|kw| combined.contains(&kw.to_ascii_lowercase()))
        .collect();
    let susp_ev_count = c.evidence_items.iter().filter(|e| e.suspicious).count().max(1);
    let collected_ratio = c.collected_evidence_ids.len() as f64 / susp_ev_count as f64;
    let flagged_count = c
        .timeline
        .iter()
        .filter(|t| t.flagged_by_user && t.suspicious)
        .count();
    let total_susp_tl = c.timeline.iter().filter(|t| t.suspicious).count().max(1);

    let mut score: u32 = 20;
    score += ((collected_ratio * 30.0).round() as u32).min(30);
    score += (((flagged_count as f64 / total_susp_tl as f64) * 20.0).round() as u32).min(20);
    score += (((matched_keywords.len() as f64 / c.expected_keywords.len().max(1) as f64) * 20.0)
        .round() as u32)
        .min(20);
    if payload.executive_summary.trim().len() > 30
        && payload.prevention_recommendations.trim().len() > 30
    {
        score += 10;
    }
    score = score.min(100);

    let mut feedback = Vec::new();
    if collected_ratio < 1.0 {
        feedback.push(
            "Collect all suspicious evidence artifacts into the Chain of Custody for a complete record.".into(),
        );
    } else {
        feedback.push("All suspicious artifacts properly preserved and hashed.".into());
    }
    if flagged_count < total_susp_tl {
        feedback.push(format!(
            "Flagged {flagged_count}/{total_susp_tl} suspicious timeline events — review remaining timestamps."
        ));
    } else {
        feedback.push("Complete suspicious event timeline accurately reconstructed.".into());
    }
    if matched_keywords.len() >= 3 {
        let joined: Vec<&str> = matched_keywords.iter().map(|s| s.as_str()).collect();
        feedback.push(format!(
            "Strong root-cause terminology covered ({}).",
            joined.join(", ")
        ));
    } else {
        let sample: Vec<&str> = c
            .expected_keywords
            .iter()
            .take(4)
            .map(String::as_str)
            .collect();
        feedback.push(format!(
            "Consider addressing key technical indicators: {}.",
            sample.join(", ")
        ));
    }

    let report = ForensicReport {
        case_id: c.id.clone(),
        case_title: c.title.clone(),
        executive_summary: payload.executive_summary,
        root_cause: payload.root_cause,
        impact_assessment: payload.impact_assessment,
        containment_actions: payload.containment_actions,
        prevention_recommendations: payload.prevention_recommendations,
        submitted_at: iso_now(),
        score,
        feedback,
        evidence_collected_count: c.collected_evidence_ids.len(),
        timeline_flagged_count: flagged_count,
    };
    c.report = Some(report.clone());
    Some(report)
}
