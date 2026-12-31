//! Resolve addresses to symbol names and typed globals after structuring.
use super::{HashMap, HashSet, HlilExpr, HlilStmt, TypeManager, float_bits};

pub(super) fn resolve_symbols(stmts: &mut [HlilStmt], symbols: &HashMap<u64, String>) {
    for stmt in stmts {
        resolve_symbols_in_stmt(stmt, symbols);
    }
}

fn resolve_symbols_in_stmt(stmt: &mut HlilStmt, symbols: &HashMap<u64, String>) {
    match stmt.statement_mut() {
        HlilStmt::Assign { dest, src } => {
            resolve_symbols_in_expr(dest, symbols);
            resolve_symbols_in_expr(src, symbols);
        }
        HlilStmt::Store { addr, value, .. } => {
            resolve_symbols_in_expr(addr, symbols);
            resolve_symbols_in_expr(value, symbols);
        }
        HlilStmt::Expr(e) => resolve_symbols_in_expr(e, symbols),
        HlilStmt::IndirectGoto(target) => resolve_symbols_in_expr(target, symbols),
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                resolve_symbols_in_expr(e, symbols);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            resolve_symbols_in_expr(cond, symbols);
            resolve_symbols(then_body, symbols);
            resolve_symbols(else_body, symbols);
        }
        HlilStmt::While { cond, body } => {
            resolve_symbols_in_expr(cond, symbols);
            resolve_symbols(body, symbols);
        }
        HlilStmt::DoWhile { body, cond } => {
            resolve_symbols(body, symbols);
            resolve_symbols_in_expr(cond, symbols);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            resolve_symbols_in_stmt(init, symbols);
            resolve_symbols_in_expr(cond, symbols);
            resolve_symbols_in_stmt(update, symbols);
            resolve_symbols(body, symbols);
        }
        HlilStmt::Block(stmts) => resolve_symbols(stmts, symbols),
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            resolve_symbols_in_expr(cond, symbols);
            for (_, body) in cases {
                resolve_symbols(body, symbols);
            }
            resolve_symbols(default, symbols);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

// An integer flag test can contain an immediate equal to a symbol
// address (e.g. CMP X0, #1, LSL #12 in a function at 0x1000).
// Keep numeric operands and shift counts literal in both resolution passes.
fn resolve_binary_operands(
    op: &crate::il::llil::BinOp,
    left: &mut HlilExpr,
    right: &mut HlilExpr,
    mut resolve: impl FnMut(&mut HlilExpr),
) {
    use crate::il::llil::BinOp;
    let flags = matches!(op, BinOp::IntCmp { .. } | BinOp::TestCmp { .. });
    let shift = matches!(op, BinOp::Shl | BinOp::Shr | BinOp::Sar);
    if !flags || !matches!(left, HlilExpr::Const(_)) {
        resolve(left);
    }
    let word_arithmetic = matches!(op, BinOp::Add | BinOp::Sub | BinOp::And)
        && matches!(
            left,
            HlilExpr::Cast {
                signed: false,
                bits: 32 | 64,
                ..
            }
        );
    if !(flags || shift || word_arithmetic) || !matches!(right, HlilExpr::Const(_)) {
        resolve(right);
    }
}

pub(super) fn resolve_symbols_in_expr(expr: &mut HlilExpr, symbols: &HashMap<u64, String>) {
    match expr {
        HlilExpr::Cast { operand, .. } => resolve_symbols_in_expr(operand, symbols),
        HlilExpr::Const(val) => {
            if let Some(name) = symbols.get(val) {
                *expr = HlilExpr::Global(*val, name.clone());
            }
        }
        HlilExpr::Deref { addr, .. } => resolve_symbols_in_expr(addr, symbols),
        HlilExpr::BinOp { op, left, right } => {
            resolve_binary_operands(op, left, right, |child| {
                resolve_symbols_in_expr(child, symbols)
            });
        }
        HlilExpr::UnaryOp { operand, .. } => resolve_symbols_in_expr(operand, symbols),
        HlilExpr::Call { target, args } => {
            resolve_symbols_in_expr(target, symbols);
            for arg in args {
                resolve_symbols_in_expr(arg, symbols);
            }
        }
        HlilExpr::AddrOf(inner) => resolve_symbols_in_expr(inner, symbols),
        HlilExpr::Select(operands) => {
            for op in operands.as_mut() {
                resolve_symbols_in_expr(op, symbols);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                resolve_symbols_in_expr(op, symbols);
            }
        }
        HlilExpr::FieldAccess { base, .. } => {
            resolve_symbols_in_expr(base, symbols);
        }
        HlilExpr::ArrayAccess { base, index } => {
            resolve_symbols_in_expr(base, symbols);
            resolve_symbols_in_expr(index, symbols);
        }
        HlilExpr::Var(_) | HlilExpr::Global(..) => {}
    }
}

// ---- Global Variable Resolution ----

pub(super) fn resolve_globals(
    stmts: &mut [HlilStmt],
    types: &TypeManager,
    integer_stores: &HashSet<u64>,
) {
    for stmt in stmts {
        resolve_globals_in_stmt(stmt, types, integer_stores);
    }
}

fn resolve_globals_in_stmt(
    stmt: &mut HlilStmt,
    types: &TypeManager,
    integer_stores: &HashSet<u64>,
) {
    let integer_store = matches!(stmt.statement(), HlilStmt::Store { .. })
        && stmt
            .origins()
            .iter()
            .any(|site| integer_stores.contains(site));
    let stmt = stmt.statement_mut();
    match stmt {
        HlilStmt::Store { addr, value, size } => {
            resolve_globals_in_expr(addr, types);
            resolve_globals_in_expr(value, types);
            let variable = match addr {
                HlilExpr::Global(address, _) => types.global_variables.get(address),
                HlilExpr::Const(_) => None,
                _ => return,
            };
            // Only a whole-object store may become a plain assignment.
            // A symbol denotes an address, a declared variable denotes its value.
            let dest = if *size == 16
                || integer_store
                    && matches!(*size, 1 | 2 | 4 | 8)
                    && variable.is_none_or(|v| types.size_of(&v.type_ref) != usize::from(*size))
            {
                let pointer = if variable.is_some() {
                    HlilExpr::AddrOf(Box::new(addr.clone()))
                } else {
                    addr.clone()
                };
                HlilExpr::Deref {
                    addr: Box::new(pointer),
                    size: *size,
                }
            } else if variable.is_some() {
                addr.clone()
            } else {
                return;
            };
            *stmt = HlilStmt::Assign {
                dest,
                src: value.clone(),
            };
        }
        HlilStmt::Assign { dest, src } => {
            resolve_globals_in_expr(dest, types);
            resolve_globals_in_expr(src, types);
        }
        HlilStmt::Expr(e) => resolve_globals_in_expr(e, types),
        HlilStmt::IndirectGoto(target) => resolve_globals_in_expr(target, types),
        HlilStmt::Return(opt) => {
            if let Some(e) = opt {
                resolve_globals_in_expr(e, types);
            }
        }
        HlilStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            resolve_globals_in_expr(cond, types);
            resolve_globals(then_body, types, integer_stores);
            resolve_globals(else_body, types, integer_stores);
        }
        HlilStmt::While { cond, body } => {
            resolve_globals_in_expr(cond, types);
            resolve_globals(body, types, integer_stores);
        }
        HlilStmt::DoWhile { body, cond } => {
            resolve_globals(body, types, integer_stores);
            resolve_globals_in_expr(cond, types);
        }
        HlilStmt::For {
            init,
            cond,
            update,
            body,
        } => {
            resolve_globals_in_stmt(init, types, integer_stores);
            resolve_globals_in_expr(cond, types);
            resolve_globals_in_stmt(update, types, integer_stores);
            resolve_globals(body, types, integer_stores);
        }
        HlilStmt::Block(inner) => resolve_globals(inner, types, integer_stores),
        HlilStmt::Switch {
            cond,
            cases,
            default,
        } => {
            resolve_globals_in_expr(cond, types);
            for (_, body) in cases {
                resolve_globals(body, types, integer_stores);
            }
            resolve_globals(default, types, integer_stores);
        }
        HlilStmt::Located { .. }
        | HlilStmt::Break
        | HlilStmt::Continue
        | HlilStmt::Label(_)
        | HlilStmt::Goto(_)
        | HlilStmt::Comment(_) => {}
    }
}

pub(super) fn resolve_globals_in_expr(expr: &mut HlilExpr, types: &TypeManager) {
    match expr {
        HlilExpr::Cast { operand, .. } => resolve_globals_in_expr(operand, types),
        HlilExpr::Const(val) => {
            if let Some(var) = types.global_variables.get(val) {
                *expr = HlilExpr::Global(*val, var.name.clone());
            }
        }
        HlilExpr::Global(addr, name) => {
            // Prefer global variable name over symbol name
            if let Some(var) = types.global_variables.get(addr) {
                *name = var.name.clone();
            }
        }
        HlilExpr::Deref { addr, size } => {
            resolve_globals_in_expr(addr, types);
            if let HlilExpr::Global(address, _) = addr.as_ref()
                && let Some(variable) = types.global_variables.get(address)
            {
                if *size != 16 && types.size_of(&variable.type_ref) == usize::from(*size) {
                    *expr = *addr.clone();
                } else {
                    // A partial load reads bytes at the object's address.
                    **addr = HlilExpr::AddrOf(addr.clone());
                }
            }
        }
        HlilExpr::BinOp { op, left, right } => {
            resolve_binary_operands(op, left, right, |child| {
                resolve_globals_in_expr(child, types)
            });
        }
        HlilExpr::UnaryOp { op, operand } => {
            resolve_globals_in_expr(operand, types);
            // A typed pool entry already supplies the floating value. Passing it
            // to a bit conversion helper would first convert it to an integer.
            if let crate::il::llil::UnaryOp::FloatFromBits { bits } = op
                && let HlilExpr::Global(address, _) = operand.as_ref()
                && let Some(variable) = types.global_variables.get(address)
                && float_bits(&variable.type_ref) == Some(*bits)
            {
                *expr = *operand.clone();
            }
        }
        HlilExpr::Call { target, args } => {
            resolve_globals_in_expr(target, types);
            for arg in args {
                resolve_globals_in_expr(arg, types);
            }
        }
        HlilExpr::AddrOf(inner) => resolve_globals_in_expr(inner, types),
        HlilExpr::FieldAccess { base, .. } => resolve_globals_in_expr(base, types),
        HlilExpr::ArrayAccess { base, index } => {
            resolve_globals_in_expr(base, types);
            resolve_globals_in_expr(index, types);
        }
        HlilExpr::Select(operands) => {
            for op in operands.as_mut() {
                resolve_globals_in_expr(op, types);
            }
        }
        HlilExpr::VectorOp { operands, .. } => {
            for op in operands {
                resolve_globals_in_expr(op, types);
            }
        }
        HlilExpr::Var(_) => {}
    }
}
