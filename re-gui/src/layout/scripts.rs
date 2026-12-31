//! Console and background script execution for the current project.
use super::SleuthreApp;

impl SleuthreApp {
    pub(super) fn run_script(&mut self, source: &str) {
        let mut goto_addr = None;

        if let Some(ref mut project) = self.project {
            match self.script_engine.eval(source, project) {
                Ok(result) => {
                    for action in &result.actions {
                        match action {
                            re_core::scripting::ScriptAction::Rename { address, new_name } => {
                                let old_name = project
                                    .functions
                                    .functions
                                    .get(address)
                                    .map(|f| f.name.clone())
                                    .unwrap_or_default();
                                project.execute(re_core::project::UndoCommand::Rename {
                                    address: *address,
                                    old_name,
                                    new_name: new_name.clone(),
                                });
                                self.output.push_str(&format!(
                                    "Renamed 0x{:x} -> {}\n",
                                    address, new_name
                                ));
                            }
                            re_core::scripting::ScriptAction::Comment { address, text } => {
                                let old_comment = project.comments.get(address).cloned();
                                project.execute(re_core::project::UndoCommand::Comment {
                                    address: *address,
                                    old_comment,
                                    new_comment: Some(text.clone()),
                                });
                                self.output
                                    .push_str(&format!("Comment at 0x{:x}: {}\n", address, text));
                            }
                            re_core::scripting::ScriptAction::Goto(addr) => {
                                goto_addr = Some(*addr);
                                self.output.push_str(&format!("Jumped to 0x{:x}\n", addr));
                            }
                            re_core::scripting::ScriptAction::Print(msg) => {
                                self.output.push_str(msg);
                                self.output.push('\n');
                            }
                            re_core::scripting::ScriptAction::ImportSymbols { path } => {
                                match import_symbols_from_path(project, path) {
                                    Ok(n) => self.output.push_str(&format!(
                                        "Imported {} symbols from {}\n",
                                        n, path
                                    )),
                                    Err(e) => self
                                        .output
                                        .push_str(&format!("Import symbols failed: {}\n", e)),
                                }
                            }
                        }
                    }
                    if !result.output.is_empty() {
                        self.output.push_str("=> ");
                        self.output.push_str(&result.output);
                        self.output.push('\n');
                    }
                }
                Err(e) => {
                    self.output.push_str(&format!("Script error: {}\n", e));
                }
            }
        } else {
            self.output.push_str("No project loaded.\n");
        }

        if let Some(addr) = goto_addr {
            self.jump_to(addr);
        }
    }

    /// Submit a plugin script to the background runner so the UI never
    /// blocks on long-running scripts. Snapshots the project state at the
    /// moment of submission; mutations come back asynchronously via
    /// [`Self::poll_plugin_results`].
    pub(crate) fn submit_plugin_script(&mut self, name: &str, source: &str) {
        let snapshot = self.snapshot_for_plugins();
        match self.plugin_runner.submit(source.to_string(), snapshot) {
            Ok(id) => {
                self.plugin_jobs.insert(id);
                self.add_toast(
                    crate::app::ToastKind::Info,
                    format!("Plugin '{}' running in background...", name),
                );
            }
            Err(e) => {
                self.add_toast(
                    crate::app::ToastKind::Error,
                    format!("Plugin submit failed: {}", e),
                );
            }
        }
    }

    fn snapshot_for_plugins(&self) -> re_core::scripting::ProjectSnapshot {
        use re_core::scripting::ProjectSnapshot;
        let Some(ref project) = self.project else {
            return ProjectSnapshot::default();
        };
        let functions: Vec<(u64, String, usize)> = project
            .functions
            .functions
            .values()
            .map(|f| {
                let size = f
                    .end_address
                    .and_then(|e| e.checked_sub(f.start_address))
                    .map(|s| s as usize)
                    .unwrap_or(0);
                (f.start_address, f.name.clone(), size)
            })
            .collect();
        let strings: Vec<(u64, String)> = project
            .strings
            .strings
            .iter()
            .map(|s| (s.address, s.value.clone()))
            .collect();
        let comments: Vec<(u64, String)> = project
            .comments
            .iter()
            .map(|(&a, t)| (a, t.clone()))
            .collect();
        ProjectSnapshot {
            functions,
            strings,
            comments,
            arch: project.arch.display_name().to_string(),
        }
    }

    /// Drain finished plugin results and apply their actions on the main
    /// thread. Called once per UI frame.
    pub(crate) fn poll_plugin_results(&mut self) {
        if self.reanalysis_receiver.is_some() {
            return;
        }
        let results = self.plugin_runner.poll();
        if results.is_empty() {
            return;
        }
        for msg in results {
            if !self.plugin_jobs.remove(&msg.id) {
                continue;
            }
            if let Some(err) = msg.error {
                self.add_toast(
                    crate::app::ToastKind::Error,
                    format!("Plugin job {} error: {}", msg.id, err),
                );
                continue;
            }
            for action in msg.actions {
                self.apply_script_action(action);
            }
            if !msg.output.is_empty() {
                self.output.push_str("=> ");
                self.output.push_str(&msg.output);
                self.output.push('\n');
            }
        }
    }

    fn apply_script_action(&mut self, action: re_core::scripting::ScriptAction) {
        use re_core::scripting::ScriptAction;
        let Some(ref mut project) = self.project else {
            return;
        };
        match action {
            ScriptAction::Rename { address, new_name } => {
                let old_name = project
                    .functions
                    .functions
                    .get(&address)
                    .map(|f| f.name.clone())
                    .unwrap_or_default();
                project.execute(re_core::project::UndoCommand::Rename {
                    address,
                    old_name,
                    new_name,
                });
            }
            ScriptAction::Comment { address, text } => {
                let old_comment = project.comments.get(&address).cloned();
                project.execute(re_core::project::UndoCommand::Comment {
                    address,
                    old_comment,
                    new_comment: Some(text),
                });
            }
            ScriptAction::Goto(addr) => {
                self.jump_to(addr);
            }
            ScriptAction::Print(msg) => {
                self.output.push_str(&msg);
                self.output.push('\n');
            }
            ScriptAction::ImportSymbols { path } => {
                if let Some(ref mut project) = self.project {
                    let _ = import_symbols_from_path(project, &path);
                }
            }
        }
    }
}

/// Import symbols from a file, applying renames and comments to the project.
/// Returns the number of symbols applied.
pub(crate) fn import_symbols_from_path(
    project: &mut re_core::project::Project,
    path: &str,
) -> Result<usize, String> {
    use re_core::import::symbols::{detect_format, parse_symbols};

    let content = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let fmt = detect_format(&content);
    let symbols = parse_symbols(&content, fmt)?;

    let mut applied = 0usize;
    for sym in &symbols {
        let old_name = project
            .functions
            .functions
            .get(&sym.address)
            .map(|f| f.name.clone());
        match old_name {
            Some(old) if old != sym.name => {
                project.execute(re_core::project::UndoCommand::Rename {
                    address: sym.address,
                    old_name: old,
                    new_name: sym.name.clone(),
                });
                applied += 1;
            }
            None => {
                // No function record yet; register rename via symbols list and comments map.
                project.symbols.push(re_core::loader::Symbol {
                    name: sym.name.clone(),
                    address: sym.address,
                    size: 0,
                    kind: re_core::loader::SymbolKind::Function,
                });
                applied += 1;
            }
            _ => {}
        }
        if let Some(ref c) = sym.comment {
            let old_comment = project.comments.get(&sym.address).cloned();
            project.execute(re_core::project::UndoCommand::Comment {
                address: sym.address,
                old_comment,
                new_comment: Some(c.clone()),
            });
        }
    }
    Ok(applied)
}
