//! Console and background script execution for the current project.
use super::SleuthreApp;

impl SleuthreApp {
    pub(super) fn run_script(&mut self, source: &str) {
        let mut goto_addr = None;

        if let Some(ref mut project) = self.project {
            match self.script_engine.eval(source, project) {
                Ok(result) => {
                    for action in result.actions {
                        if let Some(addr) = self.apply_script_action(action, true) {
                            goto_addr = Some(addr);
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
            .comments()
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
                if let Some(addr) = self.apply_script_action(action, false) {
                    self.jump_to(addr);
                }
            }
            if !msg.output.is_empty() {
                self.output.push_str("=> ");
                self.output.push_str(&msg.output);
                self.output.push('\n');
            }
        }
    }

    /// Console scripts log changes and follow the last jump after evaluation.
    /// Background jobs follow each jump and only print explicit output or errors.
    fn apply_script_action(
        &mut self,
        action: re_core::scripting::ScriptAction,
        echo: bool,
    ) -> Option<u64> {
        use re_core::scripting::ScriptAction;
        let project = self.project.as_mut()?;
        match action {
            ScriptAction::Rename { address, new_name } => {
                match project.rename_function(address, &new_name) {
                    Ok(true) if echo => self
                        .output
                        .push_str(&format!("Renamed {address:#x} -> {new_name}\n")),
                    Err(error) => self.output.push_str(&format!("Rename failed: {error}\n")),
                    _ => {}
                }
            }
            ScriptAction::Comment { address, text } => {
                if project.set_comment(address, Some(&text)) && echo {
                    self.output
                        .push_str(&format!("Comment at {address:#x}: {text}\n"));
                }
            }
            ScriptAction::Goto(addr) => {
                if echo {
                    self.output.push_str(&format!("Jumped to {addr:#x}\n"));
                }
                return Some(addr);
            }
            ScriptAction::Print(msg) => {
                self.output.push_str(&msg);
                self.output.push('\n');
            }
            ScriptAction::ImportSymbols { path } => {
                match import_symbols_from_path(project, &path) {
                    Ok(n) if echo => self
                        .output
                        .push_str(&format!("Imported {n} symbols from {path}\n")),
                    Err(error) => self
                        .output
                        .push_str(&format!("Import symbols failed: {error}\n")),
                    _ => {}
                }
            }
        }
        None
    }

    pub(super) fn execute_command(&mut self) {
        let cmd = self.command_input.trim().to_string();
        self.command_input.clear();

        // Preserve Rhai calls, string literals and punctuation in inline scripts.
        if let Some((verb, source)) = cmd.split_once(char::is_whitespace)
            && matches!(verb, "script" | "eval")
        {
            self.run_script(source.trim_start());
            return;
        }
        if cmd.is_empty() {
            return;
        }

        // Normalize syntax: goto(0x1000) -> goto 0x1000
        let normalized = cmd.replace(['(', ')', ','], " ");
        let parts: Vec<&str> = normalized.split_whitespace().collect();

        let Some(&verb) = parts.first() else { return };
        match verb {
            "g" | "goto" => {
                if parts.len() > 1 {
                    let addr_str = parts[1].trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        self.jump_to(addr);
                        self.add_toast(
                            crate::app::ToastKind::Info,
                            format!("Jumped to 0x{:X}", addr),
                        );
                    }
                }
            }
            "rename" => {
                if parts.len() > 2 {
                    let addr_str = parts[1].trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        let new_name = parts[2].trim_matches('"').to_string();
                        if let Some(ref mut project) = self.project {
                            use crate::app::ToastKind;
                            let (kind, message) = match project.rename_function(addr, &new_name) {
                                Ok(true) => (
                                    ToastKind::Success,
                                    format!("Renamed 0x{addr:X} to {new_name}"),
                                ),
                                Ok(false) => {
                                    (ToastKind::Info, format!("Name unchanged at 0x{addr:X}"))
                                }
                                Err(error) => (ToastKind::Error, error.to_string()),
                            };
                            self.add_toast(kind, message);
                        }
                    }
                }
            }
            "comment" => {
                if parts.len() > 2 {
                    let addr_str = parts[1].trim_start_matches("0x").trim_start_matches("0X");
                    if let Ok(addr) = u64::from_str_radix(addr_str, 16) {
                        let text = parts[2..].join(" ").trim_matches('"').to_string();
                        if let Some(ref mut project) = self.project
                            && project.set_comment(addr, Some(&text))
                        {
                            self.add_toast(
                                crate::app::ToastKind::Success,
                                format!("Added comment at 0x{addr:X}"),
                            );
                        }
                    }
                }
            }
            "list" | "ls" => {
                if let Some(ref project) = self.project {
                    self.output.push_str("Functions:\n");
                    for f in project.functions.functions.values().take(10) {
                        self.output
                            .push_str(&format!("  0x{:X} - {}\n", f.start_address, f.name));
                    }
                    self.output.push_str("  ...\n");
                }
            }
            "script" | "eval" => {
                // Evaluate inline Rhai script: script <expression>
                let script_src = parts[1..].join(" ");
                if script_src.is_empty() {
                    self.output.push_str("Usage: script <rhai expression>\n");
                } else {
                    self.run_script(&script_src);
                }
            }
            "run" | "load" => {
                // Load and run a Rhai script file: run <path>
                if parts.len() > 1 {
                    let path = parts[1..].join(" ").trim_matches('"').to_string();
                    let path = std::path::PathBuf::from(path);
                    if path.exists() {
                        match std::fs::read_to_string(&path) {
                            Ok(script_src) => {
                                self.output
                                    .push_str(&format!("Running {}...\n", path.display()));
                                self.run_script(&script_src);
                            }
                            Err(e) => {
                                self.output
                                    .push_str(&format!("Error reading file: {}\n", e));
                            }
                        }
                    } else {
                        self.output
                            .push_str(&format!("File not found: {}\n", path.display()));
                    }
                } else {
                    // Open file picker
                    if let Some(path) = rfd::FileDialog::new()
                        .add_filter("Rhai Scripts", &["rhai", "rs", "txt"])
                        .pick_file()
                    {
                        match std::fs::read_to_string(&path) {
                            Ok(script_src) => {
                                self.output
                                    .push_str(&format!("Running {}...\n", path.display()));
                                self.run_script(&script_src);
                            }
                            Err(e) => {
                                self.output
                                    .push_str(&format!("Error reading file: {}\n", e));
                            }
                        }
                    }
                }
            }
            "help" => {
                self.output.push_str("Commands:\n");
                self.output
                    .push_str("  g/goto <addr>          - Jump to address\n");
                self.output
                    .push_str("  rename <addr> <name>   - Rename function\n");
                self.output
                    .push_str("  comment <addr> <text>  - Add comment\n");
                self.output
                    .push_str("  list                   - List first 10 functions\n");
                self.output
                    .push_str("  script <expr>          - Evaluate Rhai expression\n");
                self.output
                    .push_str("  run [path]             - Run a Rhai script file\n");
                self.output
                    .push_str("  help                   - Show this help\n");
            }
            _ => {
                self.add_toast(
                    crate::app::ToastKind::Error,
                    format!("Unknown command: {}", parts[0]),
                );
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
    let (_, symbols) = re_core::import::symbols::read_symbol_file(path)?;
    Ok(project.import_symbols(&symbols))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ToastKind;
    use re_core::project::Project;
    use re_core::scripting::ScriptAction;

    #[test]
    fn missing_rename_target_is_reported_without_recording_an_edit() {
        let mut app = SleuthreApp::default();
        app.project = Some(Project::new("test".into(), "test".into()));
        app.command_input = "rename 0x1000 missing".into();
        app.execute_command();
        assert!(
            app.toasts
                .last()
                .is_some_and(|t| t.kind == ToastKind::Error)
        );
        app.command_input = r#"script rename(0x1000, "missing")"#.into();
        app.execute_command();
        app.apply_script_action(
            ScriptAction::Rename {
                address: 0x1000,
                new_name: "plugin".into(),
            },
            false,
        );
        assert_eq!(app.output.matches("Rename failed").count(), 2);
        let project = app.project.as_ref().unwrap();
        assert_eq!(project.edit_generation(), 0);
        assert!(!project.can_undo());
    }

    #[test]
    fn inline_script_preserves_punctuation_and_undo_across_plugin_edits() {
        let mut app = SleuthreApp::default();
        app.project = Some(Project::new("test".into(), "test".into()));
        app.command_input = "(,)".into();
        app.execute_command();
        app.command_input = r#"eval set_comment(0x1000, "call(a,  b)")"#.into();
        app.execute_command();
        app.apply_script_action(
            ScriptAction::Comment {
                address: 0x1000,
                text: "plugin".into(),
            },
            false,
        );
        let project = app.project.as_mut().unwrap();
        assert_eq!(project.comments()[&0x1000], "plugin");
        project.undo().unwrap();
        assert_eq!(project.comments()[&0x1000], "call(a,  b)");
        project.undo().unwrap();
        assert!(project.comments().is_empty());
    }
}
