//! AArch64 leaf functions with a single update guarded by a bit or zero test. Normal
//! forwarding loses the incoming register at a loop backedge.
use super::{
    AbiRegisters, BinOp, ConversionInt, E, Evidence, Lane, LlilFunction, Location, Origin,
};
use crate::il::llil::{ExprId, FlagCondition, LlilInst, LlilStmt as S};

struct Guard<'a> {
    condition: ExprId,
    update: &'a LlilInst,
    exit: u64,
    looping: bool,
    shared_exit: bool,
}

fn guard(il: &LlilFunction) -> Option<Guard<'_>> {
    // The recorded extent can include padding beyond the final RET.
    let [first, second, third, tail @ ..] = il.instructions.as_slice() else {
        return None;
    };
    let jumps_to =
        |id: ExprId, address| matches!(il.exprs.get(id), Some(E::Const(a)) if *a == address);
    let (condition, update, exit, looping) = match (first.stmts.as_slice(), second.stmts.as_slice())
    {
        // if (bit) update; return;
        ([S::BranchIf { cond, target }], _) if jumps_to(*target, third.address) => {
            (*cond, second, third, false)
        }
        // A separate return on each path, or a while loop.
        ([S::BranchIf { cond, target }], _) => {
            let exit = tail.first().filter(|i| jumps_to(*target, i.address))?;
            let looping = match third.stmts.as_slice() {
                [S::Return] => false,
                [S::Jump { target }] if jumps_to(*target, first.address) => true,
                _ => return None,
            };
            (*cond, second, exit, looping)
        }
        // do update; while (bit);
        (_, [S::BranchIf { cond, target }]) if jumps_to(*target, first.address) => {
            (*cond, first, third, true)
        }
        _ => return None,
    };
    matches!(exit.stmts.as_slice(), [S::Return]).then_some(Guard {
        condition,
        update,
        exit: exit.address,
        looping,
        shared_exit: exit.address == third.address,
    })
}

fn updates_self(il: &LlilFunction, update: &LlilInst, dest: &str, left: ExprId) -> bool {
    let Some(input) = crate::il::lifter_arm64::comparison_register(il, left) else {
        return false;
    };
    match update.stmts.as_slice() {
        [_] => input == dest,
        // ADDS/SUBS/ANDS snapshot the input before writing flags and X0.
        [
            S::SetReg { dest: saved, src },
            S::SetReg { dest: flags, .. },
            _,
        ] => {
            saved == input
                && flags == "__flags"
                && matches!(il.exprs.get(*src), Some(E::Reg(r)) if r == "x0")
        }
        _ => false,
    }
}

impl Evidence {
    pub(in super::super) fn guarded_result(&mut self, il: &LlilFunction, abi: AbiRegisters) {
        let Some(Guard {
            condition,
            update,
            exit,
            looping,
            shared_exit,
        }) = guard(il)
        else {
            return;
        };
        let Some(E::BinOp { op, left, right }) = il.exprs.get(condition) else {
            return;
        };
        let Some(E::Const(rhs)) = il.exprs.get(*right) else {
            return;
        };
        let bits = match op {
            BinOp::TestCmp {
                bits,
                condition: FlagCondition::E | FlagCondition::Ne,
            } if rhs.is_power_of_two() => *bits,
            BinOp::IntCmp {
                bits,
                add: false,
                condition: FlagCondition::E | FlagCondition::Ne,
            } if *rhs == 0 => *bits,
            _ => return,
        };
        let [.., S::SetReg { dest, src }] = update.stmts.as_slice() else {
            return;
        };
        let Some(value) = il.exprs.get(*src) else {
            return;
        };
        if let E::Float { bits, operand } = value
            && !looping
            && shared_exit
            && matches!(dest.as_str(), "d0" | "s0")
            && matches!(il.exprs.get(*operand), Some(E::Reg(_)))
            && let Some(reg) = abi.float_register(0, *bits)
        {
            // A skipped FMOV leaves the original first FP input in place.
            self.reads.insert((Location::Register(reg), *bits));
            self.exits.insert(
                exit,
                Lane {
                    bits: *bits,
                    origin: Origin::Conditional,
                },
            );
            self.bad_exit = false;
            return;
        }
        if !matches!(il.exprs.get(*left), Some(E::Reg(reg)) if matches!(reg.as_str(), "x0" | "w0"))
        {
            return;
        }
        let width = match dest.as_str() {
            "w0" => 32,
            "x0" => 64,
            _ => return,
        };
        let operand = match value {
            E::Zx { operand, .. } => il.exprs.get(*operand),
            _ => Some(value),
        };
        match operand {
            Some(E::Const(_)) if !looping => {}
            Some(E::Reg(from)) if !looping && matches!(from.as_str(), "w1" | "x1") => {
                self.predicate_widths.insert(1, width);
            }
            Some(E::BinOp {
                op: BinOp::Add | BinOp::Sub | BinOp::And | BinOp::Or | BinOp::Xor,
                left,
                right,
            }) if matches!(il.exprs.get(*right), Some(E::Const(_)))
                && updates_self(il, update, dest, *left) => {}
            _ => return,
        }
        // The guard can read X0 while the update writes W0, or vice versa.
        // Preserve the actual write width after SSA unifies the aliases.
        if !matches!(value, E::Zx { .. }) {
            self.guarded_update = Some((update.address, width));
        }
        let width = width.max(bits);
        self.predicate_widths.insert(0, width);
        self.integer_exits.insert(if width == 32 {
            ConversionInt::U32
        } else {
            ConversionInt::U64
        });
        self.missing_integer_exit = false;
        self.retained_integer = Some(exit);
    }
}
