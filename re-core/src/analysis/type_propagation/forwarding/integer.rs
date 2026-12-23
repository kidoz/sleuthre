//! Model low integer bits independently from the width of the ABI slot.
//! A 32-bit write defines its parent register on x86-64 and AArch64.
//! Smaller register writes leave unknown upper bits and kill the old value.
use super::{E, Layout, LlilFunction, State, Value, Values};
use crate::types::{PrimitiveType as P, TypeRef};

impl Value {
    pub(crate) fn input(self) -> Option<usize> {
        match self {
            Self::Input(slot) | Self::Integer { slot, .. } => Some(slot),
            Self::Call { .. } => None,
        }
    }

    /// The receiving prototype establishes that this is an integer use.
    /// A sign extension into EDI followed by a 64-bit use, for instance,
    /// is not a sign extension into RDI.
    pub(crate) fn integer_type(self, target: &TypeRef) -> Option<TypeRef> {
        let Self::Integer {
            bits,
            signed,
            width,
            ..
        } = self
        else {
            return None;
        };
        let mut ty = target;
        while let TypeRef::Const(t) | TypeRef::Volatile(t) = ty {
            ty = t;
        }
        let TypeRef::Primitive(
            p @ (P::I8 | P::U8 | P::I16 | P::U16 | P::I32 | P::U32 | P::I64 | P::U64),
        ) = ty
        else {
            return None;
        };
        let sink = p.size(crate::arch::Architecture::X86_64) * 8;
        if sink < bits.into() || sink > width.into() {
            return None;
        }
        if sink == usize::from(bits) {
            return Some(target.clone());
        }
        Some(TypeRef::Primitive(match (bits, signed?) {
            (8, true) => P::I8,
            (8, false) => P::U8,
            (16, true) => P::I16,
            (16, false) => P::U16,
            (32, true) => P::I32,
            (32, false) => P::U32,
            _ => return None,
        }))
    }
}

fn narrow(values: Values, bits: u8, signed: Option<bool>, width: u8) -> Option<Values> {
    values
        .into_iter()
        .map(|value| {
            let slot = value.input()?;
            if let Value::Integer {
                bits: prev,
                signed: sign,
                width: old,
                ..
            } = value
            {
                if bits > old {
                    return None;
                }
                if bits > prev {
                    return signed.is_none().then_some(Value::Integer {
                        slot,
                        bits: prev,
                        signed: sign,
                        width: bits,
                    });
                }
            }
            Some(Value::Integer {
                slot,
                bits,
                signed,
                width,
            })
        })
        .collect()
}

impl State<'_> {
    pub(super) fn register(&self, layout: Layout, name: &str, bits: u8) -> Option<Values> {
        if matches!(name, "ah" | "bh" | "ch" | "dh") {
            return None;
        }
        if bits == layout.word * 8 {
            return self.regs.get(name).cloned();
        }
        if !matches!(bits, 8 | 16 | 32) || bits > layout.word * 8 {
            return None;
        }
        let values = self.regs.get(&layout.canonical(name))?.clone();
        narrow(values, bits, None, bits)
    }

    pub(super) fn assignment(
        &self,
        layout: Layout,
        il: &LlilFunction,
        dest: &str,
        reg: &str,
        src: usize,
    ) -> Option<(Values, bool)> {
        let arm = layout.sp == "sp";
        let width = if layout.full(dest, reg) {
            layout.word * 8
        } else if (arm && dest.starts_with('w'))
            || (!arm && crate::il::lifter_x86::x86_operand_width_bits(dest) == Some(32))
        {
            32
        } else {
            return None;
        };
        // A signed load into Wn extends to 32 bits, then clears the top
        // half of Xn. The inner extension determines the input's type.
        let src = match *il.exprs.get(src)? {
            E::Zx { bits: 32, operand }
                if arm
                    && width == 32
                    && matches!(il.exprs.get(operand), Some(E::Sx { bits: 8 | 16, .. })) =>
            {
                operand
            }
            _ => src,
        };
        let (operand, bits, sign) = match *il.exprs.get(src)? {
            E::Sx { operand, bits } => (operand, bits, Some(true)),
            E::Zx { operand, bits } => (operand, bits, Some(false)),
            E::Load {
                size: size @ (1 | 2),
                ..
            } if arm => (src, size * 8, Some(false)),
            _ => (src, width, None),
        };
        if !matches!(bits, 8 | 16 | 32 | 64) || bits > width {
            return None;
        }
        let (values, load) = match il.exprs.get(operand)? {
            E::Reg(from) => (self.register(layout, from, bits)?, false),
            E::Load { addr, size } if *size == bits / 8 => {
                (self.stack.load(layout, il, *addr, *size)?, true)
            }
            _ => return None,
        };
        let result = if sign.is_some() || (load && bits < layout.word * 8) {
            // A 32-bit write clears the upper half on both 64-bit targets.
            // Only a zero extension still has the same meaning at 64 bits.
            let defined = if sign == Some(false) && width == 32 {
                layout.word * 8
            } else {
                width
            };
            narrow(values, bits, sign, defined)?
        } else {
            values
        };
        Some((result, load))
    }
}

impl super::Forwarding {
    /// A stack-only x86 wrapper can forward int64_t as two independent
    /// words. Require an exact, complete permutation of incoming words and
    /// keep the pair in low/high order. Unproved pairs remain untyped.
    pub(crate) fn combine_words<'s>(
        &mut self,
        entry: u64,
        signature: impl Fn(u64) -> Option<&'s crate::types::FunctionSignature>,
    ) {
        use super::{MAX_ARGUMENTS, Value::Input};
        let Some((&(site, _), &(callee, _))) = self.arguments.first_key_value() else {
            return;
        };
        let Some(sig) = signature(callee) else { return };
        if sig.is_variadic
            || sig.parameters.len() > MAX_ARGUMENTS
            || self
                .arguments
                .keys()
                .any(|&(s, i)| s != site || !self.stack_arguments.contains_key(&(s, i)))
        {
            return;
        }
        let mut words = 0;
        let mut params = Vec::new();
        let input = |index| {
            let (_, values) = self.arguments.get(&(site, index))?;
            if values.len() != 1 {
                return None;
            }
            match *values.first()? {
                Input(i) => Some(i),
                _ => None,
            }
        };
        for param in &sig.parameters {
            let Some(low) = input(words) else { return };
            let mut ty = &param.type_ref;
            while let TypeRef::Const(t) | TypeRef::Volatile(t) = ty {
                ty = t;
            }
            let wide = matches!(ty, TypeRef::Primitive(P::I64 | P::U64));
            if wide {
                if input(words + 1) != Some(low + 1) {
                    return;
                }
            } else if !super::super::single_slot(ty, true) {
                return;
            }
            params.push((low, wide));
            words += if wide { 2 } else { 1 };
        }
        if words == params.len() || words != self.arguments.len() {
            return;
        }
        let mut order: Vec<_> = (0..params.len()).collect();
        order.sort_by_key(|&i| params[i].0);
        let mut map = Vec::new();
        let mut logical = vec![0; params.len()];
        for (slot, &i) in order.iter().enumerate() {
            let (low, wide) = params[i];
            if low != map.len() {
                return;
            }
            if let Some(caller) = signature(entry)
                && caller
                    .parameters
                    .get(slot)
                    .is_none_or(|p| p.type_ref != sig.parameters[i].type_ref)
            {
                return;
            }
            logical[i] = slot;
            map.push((slot, wide.then_some(false)));
            if wide {
                map.push((slot, Some(true)));
            }
        }
        // A return of either half is not a return of the whole argument.
        if self.results.iter().any(|v| v.input().is_some()) {
            return;
        }
        self.paired_call = Some(site);
        // Keep the physical store sites for both halves for pseudocode cleanup.
        self.arguments.clear();
        for (i, &slot) in logical.iter().enumerate() {
            self.arguments
                .insert((site, i), (callee, Values::from([Input(slot)])));
        }
        self.reads = self
            .reads
            .iter()
            .filter_map(|&word| map.get(word).map(|p| p.0))
            .collect();
        self.stack_loads.retain(|&addr, values| {
            let Some(&Input(word)) = values.first() else {
                return false;
            };
            let Some(&(slot, half)) = map.get(word) else {
                return false;
            };
            if values.len() != 1 {
                return false;
            }
            if let Some(high) = half {
                self.halves.insert(addr, high);
            }
            *values = Values::from([Input(slot)]);
            true
        });
    }
}
