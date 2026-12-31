//! Simplify structured control flow after lowering.
use super::{HlilExpr, HlilStmt};
use std::collections::HashSet;

/// Remove statements that are unreachable because they follow an unconditional
/// control transfer (`return`/`goto`/`break`/`continue`) with no intervening
/// label. In structured HLIL the only way back into such code is a label (a goto
/// target), so everything up to the next label is dead.
pub(super) fn prune_unreachable_statements(stmts: &mut Vec<HlilStmt>) {
    let mut result = Vec::with_capacity(stmts.len());
    let mut dead = false;
    for mut stmt in std::mem::take(stmts) {
        if matches!(stmt.statement(), HlilStmt::Label(_)) {
            dead = false;
        } else if dead {
            continue;
        }

        // Recurse into nested bodies of kept statements.
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                prune_unreachable_statements(then_body);
                prune_unreachable_statements(else_body);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => prune_unreachable_statements(body),
            HlilStmt::Block(inner) => prune_unreachable_statements(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    prune_unreachable_statements(body);
                }
                prune_unreachable_statements(default);
            }
            _ => {}
        }

        let terminates = matches!(
            stmt.statement(),
            HlilStmt::Return(_)
                | HlilStmt::Goto(_)
                | HlilStmt::IndirectGoto(_)
                | HlilStmt::Break
                | HlilStmt::Continue
        );
        result.push(stmt);
        if terminates {
            dead = true;
        }
    }
    *stmts = result;
}

/// Remove control-flow noise where a `goto` targets the statement that
/// immediately follows it — the most common artifact of branch-based
/// structuring. Two shapes are collapsed, recursively and at every nesting
/// level:
///
/// - a bare `goto L;` directly before `L:` (the jump is a fall-through);
/// - an `if (c) { ... } else { goto L }` directly before `L:` — the else
///   branch is equivalent to no else, since control reaches `L` regardless.
///
/// A trailing `goto L` as the last statement of a `then`/`else` body is also
/// dropped when `L` is the statement right after the enclosing `if`. This is
/// purely cosmetic and order-preserving; `remove_unused_labels` then deletes
/// any label left with no referent.
pub(super) fn eliminate_redundant_gotos(stmts: &mut Vec<HlilStmt>) {
    // First recurse so inner bodies are simplified before we look across the
    // boundary between a body's tail and the following label.
    for stmt in stmts.iter_mut() {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                eliminate_redundant_gotos(then_body);
                eliminate_redundant_gotos(else_body);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => eliminate_redundant_gotos(body),
            HlilStmt::Block(inner) => eliminate_redundant_gotos(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases.iter_mut() {
                    eliminate_redundant_gotos(body);
                }
                eliminate_redundant_gotos(default);
            }
            _ => {}
        }
    }

    // The label following statement `i` (skipping the goto we may drop) is the
    // first `Label` reachable as the next statement.
    let mut i = 0;
    while i < stmts.len() {
        let next_label = match stmts.get(i + 1).map(HlilStmt::statement) {
            Some(HlilStmt::Label(addr)) => Some(*addr),
            _ => None,
        };

        // Shape 1: bare `goto L;` right before `L:`.
        if let HlilStmt::Goto(addr) = stmts[i].statement()
            && next_label == Some(*addr)
        {
            stmts.remove(i);
            continue;
        }

        // Shape 2: `if (...) {..} else { goto L }` right before `L:` — drop
        // the else; and a trailing `goto L` at the end of either branch.
        if let HlilStmt::If {
            then_body,
            else_body,
            ..
        } = stmts[i].statement_mut()
            && let Some(label) = next_label
        {
            drop_trailing_goto_to(then_body, label);
            drop_trailing_goto_to(else_body, label);
        }

        i += 1;
    }
}

/// Drop a `goto label` that is the last statement of `body`.
fn drop_trailing_goto_to(body: &mut Vec<HlilStmt>, label: u64) {
    if let Some(HlilStmt::Goto(addr)) = body.last().map(HlilStmt::statement)
        && *addr == label
    {
        body.pop();
    }
}

pub(super) fn remove_unused_labels(stmts: &mut Vec<HlilStmt>) {
    // 1. Collect used labels
    let mut used = HashSet::new();
    collect_used_labels(stmts, &mut used);

    // 2. Remove unused labels
    stmts.retain(|stmt| {
        if let HlilStmt::Label(addr) = stmt {
            used.contains(addr)
        } else {
            true
        }
    });

    // Recurse
    for stmt in stmts {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                remove_unused_labels(then_body);
                remove_unused_labels(else_body);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => {
                remove_unused_labels(body);
            }
            HlilStmt::Block(inner) => remove_unused_labels(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    remove_unused_labels(body);
                }
                remove_unused_labels(default);
            }
            _ => {}
        }
    }
}

fn collect_used_labels(stmts: &[HlilStmt], used: &mut HashSet<u64>) {
    for stmt in stmts {
        match stmt.statement() {
            HlilStmt::Goto(addr) => {
                used.insert(*addr);
            }
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                collect_used_labels(then_body, used);
                collect_used_labels(else_body, used);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => {
                collect_used_labels(body, used);
            }
            HlilStmt::Block(inner) => collect_used_labels(inner, used),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    collect_used_labels(body, used);
                }
                collect_used_labels(default, used);
            }
            _ => {}
        }
    }
}

/// Post-pass: fold `result = expr; return;` into `return expr;`.
#[cfg(test)]
pub(super) fn fold_return_values(stmts: &mut Vec<HlilStmt>) {
    fold_register_returns(stmts, "result")
}

pub(super) fn fold_register_returns(stmts: &mut Vec<HlilStmt>, register: &str) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        let should_fold = {
            if let HlilStmt::Assign {
                dest: HlilExpr::Var(name),
                ..
            } = stmts[i].statement()
            {
                (name == register
                    || name
                        .strip_prefix(register)
                        .is_some_and(|suffix| suffix.starts_with('_')))
                    && matches!(stmts[i + 1].statement(), HlilStmt::Return(None))
            } else {
                false
            }
        };
        if should_fold {
            let src = if let HlilStmt::Assign { src, .. } = stmts[i].statement() {
                src.clone()
            } else {
                unreachable!()
            };
            let ret = stmts.remove(i + 1);
            *stmts[i].statement_mut() = HlilStmt::Return(Some(src));
            stmts[i].merge_origins(&ret);
        }
        i += 1;
    }
    // Recurse into nested bodies.
    for stmt in stmts.iter_mut() {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                fold_register_returns(then_body, register);
                fold_register_returns(else_body, register);
            }
            HlilStmt::While { body, .. }
            | HlilStmt::DoWhile { body, .. }
            | HlilStmt::For { body, .. } => {
                fold_register_returns(body, register);
            }
            HlilStmt::Block(inner) => fold_register_returns(inner, register),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    fold_register_returns(body, register);
                }
                fold_register_returns(default, register);
            }
            _ => {}
        }
    }
}

/// Post-pass: detect `init; while(cond) { body; update; }` and convert to
/// `for(init; cond; update) { body; }`.
///
/// Pattern matched:
///   Assign { ... }          <- init
///   While { cond, body }    <- body must end with an Assign (the update)
pub(super) fn detect_for_loops(stmts: &mut Vec<HlilStmt>) {
    let mut i = 0;
    while i + 1 < stmts.len() {
        // Pattern: Assign followed by While whose body ends with an Assign
        let should_convert = matches!(stmts[i].statement(), HlilStmt::Assign { .. })
            && matches!(stmts[i + 1].statement(), HlilStmt::While { body, .. } if body.len() >= 2 && matches!(body.last().map(HlilStmt::statement), Some(HlilStmt::Assign { .. })));

        if should_convert {
            let init = Box::new(stmts[i].statement().clone());
            if let HlilStmt::While { cond, body } = stmts[i + 1].statement() {
                let update = body.last().expect("loop body length checked above");
                let update = Box::new(update.clone());
                let loop_body = body[..body.len() - 1].to_vec();
                let cond = cond.clone();

                let loop_stmt = stmts.remove(i + 1);
                stmts[i].merge_origins(&loop_stmt);
                stmts[i].merge_origins(&update);
                *stmts[i].statement_mut() = HlilStmt::For {
                    init,
                    cond,
                    update,
                    body: loop_body,
                };
                continue;
            }
        }
        i += 1;
    }

    // Recurse into nested structures
    for stmt in stmts.iter_mut() {
        match stmt.statement_mut() {
            HlilStmt::If {
                then_body,
                else_body,
                ..
            } => {
                detect_for_loops(then_body);
                detect_for_loops(else_body);
            }
            HlilStmt::While { body, .. } | HlilStmt::DoWhile { body, .. } => {
                detect_for_loops(body);
            }
            HlilStmt::For { body, .. } => detect_for_loops(body),
            HlilStmt::Block(inner) => detect_for_loops(inner),
            HlilStmt::Switch { cases, default, .. } => {
                for (_, body) in cases {
                    detect_for_loops(body);
                }
                detect_for_loops(default);
            }
            _ => {}
        }
    }
}
