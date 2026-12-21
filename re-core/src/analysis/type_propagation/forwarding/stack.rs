//! Normalize frame-relative addresses to entry SP plus a byte displacement.
//! An unbound frame pointer can identify local spills but cannot establish
//! an incoming argument or prove disjointness with SP.
use super::floating::Lane;
use super::{AbiRegisters, E, LlilFunction, MAX_ARGUMENTS, MAX_VALUES, Transfer, Value, Values};
use crate::il::llil::BinOp;
use std::collections::{BTreeMap, HashMap};

#[derive(Clone)]
pub(super) enum Stored {
    Integer(Values),
    Float(Lane),
    /// Untyped member of a saved register pair, tracked only for an
    /// exact-width restore. It cannot provide argument or type evidence.
    Saved,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Address {
    entry: bool,
    offset: i64,
}

impl Address {
    fn add(self, delta: i64) -> Option<Self> {
        let offset = self.offset.checked_add(delta)?;
        Some(Self { offset, ..self })
    }
}

/// The return address occupies a stack word on x86. Windows x64 callers
/// additionally reserve four home slots before their first stack argument.
#[derive(Clone, Copy)]
pub(super) struct Layout {
    pub word: u8,
    pub sp: &'static str,
    fp: &'static str,
    home: i64,
    pub first: usize,
}

impl Layout {
    pub fn new(abi: AbiRegisters) -> Self {
        let (word, sp, fp, home) = match abi.ret_reg {
            "eax" => (4, "esp", "ebp", 0),
            "x0" => (8, "sp", "x29", 0),
            _ => (
                8,
                "rsp",
                "rbp",
                if abi.arg_regs.first() == Some(&"rcx") {
                    32
                } else {
                    0
                },
            ),
        };
        Self {
            word,
            sp,
            fp,
            home,
            first: abi.arg_regs.len(),
        }
    }

    fn incoming(self, slot: usize) -> Address {
        let ret = if self.sp == "sp" {
            0
        } else {
            i64::from(self.word)
        };
        Address {
            entry: true,
            offset: ret + self.home + (slot - self.first) as i64 * i64::from(self.word),
        }
    }

    pub fn canonical(self, reg: &str) -> String {
        // SP is full-width on AArch64 and a partial register on x86.
        if reg == "sp" || (self.sp == "sp" && reg == "wsp") {
            return self.sp.into();
        }
        let mut name = crate::il::mlil::canonical_register(reg);
        if self.word == 4
            && matches!(
                name.as_str(),
                "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rsp" | "rbp"
            )
        {
            name.replace_range(..1, "e");
        }
        name
    }

    pub fn full(self, reg: &str, canonical: &str) -> bool {
        if self.word == 4 {
            matches!(
                reg,
                "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "esp" | "ebp"
            )
        } else {
            canonical == reg
        }
    }
}

#[derive(Clone, Default)]
pub(super) struct Stack<'a> {
    bases: HashMap<&'a str, Address>,
    cells: BTreeMap<Address, (Stored, Option<Transfer>, u8)>,
    // Bits for untouched incoming argument words. A later unknown store
    // must not allow a missing cell to turn back into an entry argument.
    pristine: u16,
}

impl<'a> Stack<'a> {
    pub fn entry(layout: Layout) -> Self {
        Self {
            bases: HashMap::from([
                (
                    layout.sp,
                    Address {
                        entry: true,
                        offset: 0,
                    },
                ),
                (
                    layout.fp,
                    Address {
                        entry: false,
                        offset: 0,
                    },
                ),
            ]),
            pristine: u16::MAX,
            ..Default::default()
        }
    }

    pub fn merge(&mut self, other: &Self) -> bool {
        let old = (self.bases.len(), self.cells.len(), self.pristine);
        self.bases.retain(|r, v| other.bases.get(r) == Some(v));
        self.pristine &= other.pristine;
        let mut changed = false;
        self.cells.retain(|addr, (values, site, size)| {
            let Some((more, other_site, other_size)) = other.cells.get(addr) else {
                return false;
            };
            if size != other_size {
                return false;
            }
            if site.is_some() && site != other_site {
                changed = true;
                *site = None;
            }
            match (values, more) {
                (Stored::Integer(values), Stored::Integer(more)) => {
                    let n = values.len();
                    values.extend(more);
                    changed |= n != values.len();
                    values.len() <= MAX_VALUES
                }
                (Stored::Float(a), Stored::Float(b)) => a == b && site.is_some(),
                _ => false,
            }
        });
        changed || old != (self.bases.len(), self.cells.len(), self.pristine)
    }

    fn address(&self, il: &LlilFunction, mut id: usize) -> Option<Address> {
        let mut delta = 0i64;
        for _ in 0..8 {
            match il.exprs.get(id)? {
                E::Reg(reg) => return self.bases.get(reg.as_str())?.add(delta),
                E::BinOp { op, left, right } => {
                    let E::Const(k) = *il.exprs.get(*right)? else {
                        return None;
                    };
                    delta = match op {
                        BinOp::Add => delta.checked_add(k as i64)?,
                        BinOp::Sub => delta.checked_sub(k as i64)?,
                        _ => return None,
                    };
                    id = *left;
                }
                _ => return None,
            }
        }
        None
    }

    pub fn is_stack_address(&self, il: &LlilFunction, id: usize) -> bool {
        self.address(il, id).is_some()
    }

    pub fn private(&self, il: &LlilFunction, addr: usize, size: u8) -> bool {
        self.address(il, addr)
            .is_some_and(|a| a.entry && a.offset <= -i64::from(size))
    }

    pub fn saved(&self, il: &LlilFunction, src: usize) -> Option<Transfer> {
        let operand = match *il.exprs.get(src)? {
            E::Float { operand, bits: 64 } => operand,
            _ => src,
        };
        let E::Load { addr, size: 8 } = *il.exprs.get(operand)? else {
            return None;
        };
        let (Stored::Saved, site, 8) = self.cells.get(&self.address(il, addr)?)? else {
            return None;
        };
        *site
    }

    fn clear(&mut self) {
        self.cells.clear();
        self.pristine = 0;
    }

    pub fn after_call(&mut self, layout: Layout) {
        self.clear();
        self.bases
            .retain(|&name, _| name == layout.sp || name == layout.fp);
    }

    pub fn assign(
        &mut self,
        layout: Layout,
        il: &LlilFunction,
        dest: &'a str,
        kill: &str,
        src: usize,
    ) {
        let next = if layout.full(dest, kill) {
            self.address(il, src)
        } else {
            None
        };
        let prev = self.bases.remove(kill);
        if kill == layout.sp {
            match (prev, next) {
                (Some(a), Some(b)) if a.entry == b.entry => {
                    // A popped slot is dead even if SP is later decremented again.
                    if b.offset > a.offset {
                        self.cells.retain(|address, _| {
                            address.entry == b.entry && address.offset >= b.offset
                        });
                        if b.offset > 0 {
                            for slot in layout.first..MAX_ARGUMENTS {
                                if layout.incoming(slot).offset < b.offset {
                                    self.pristine &= !(1 << slot);
                                }
                            }
                        }
                    }
                }
                _ => self.clear(),
            }
        }
        if let Some(address) = next {
            self.bases.insert(dest, address);
        }
    }

    pub fn load(&self, layout: Layout, il: &LlilFunction, addr: usize, size: u8) -> Option<Values> {
        if !matches!(size, 1 | 2 | 4 | 8) || size > layout.word {
            return None;
        }
        let address = self.address(il, addr)?;
        if let Some((values, _, stored)) = self.cells.get(&address) {
            let Stored::Integer(values) = values else {
                return None;
            };
            return (*stored == size).then(|| values.clone());
        }
        let input = (layout.first..MAX_ARGUMENTS)
            .find(|&slot| self.pristine & (1 << slot) != 0 && address == layout.incoming(slot))?;
        Some(Values::from([Value::Input(input)]))
    }

    pub fn integer_spill(
        &self,
        il: &LlilFunction,
        addr: usize,
        size: u8,
    ) -> Option<(Value, Transfer)> {
        if !self.private(il, addr, size) {
            return None;
        }
        let (Stored::Integer(values), Some(store), width) =
            self.cells.get(&self.address(il, addr)?)?
        else {
            return None;
        };
        if *width != size || values.len() != 1 {
            return None;
        }
        Some((*values.first()?, *store))
    }

    pub fn float_load(
        &self,
        layout: Layout,
        il: &LlilFunction,
        addr: usize,
        bits: u8,
    ) -> Option<(Lane, Option<Transfer>)> {
        let address = self.address(il, addr)?;
        if let Some((stored, site, _)) = self.cells.get(&address) {
            let Stored::Float(lane) = stored else {
                return None;
            };
            return (lane.bits == bits).then_some((*lane, *site));
        }
        let input = (layout.first..MAX_ARGUMENTS)
            .find(|&slot| self.pristine & (1 << slot) != 0 && address == layout.incoming(slot))?;
        Some((Lane::stack(input - layout.first, bits), None))
    }

    pub fn store(
        &mut self,
        layout: Layout,
        il: &LlilFunction,
        addr: usize,
        size: u8,
        values: Option<Stored>,
        site: Option<Transfer>,
    ) {
        // The x86 lifter uses the same SP decrement expression in both
        // statements of a push. SP has already been updated here.
        let address = if site.is_none() {
            self.bases.get(layout.sp).copied()
        } else {
            self.address(il, addr)
        };
        let Some(address) = address else {
            self.clear();
            return;
        };
        let Some(end) = address.offset.checked_add(size.into()).filter(|_| size > 0) else {
            self.clear();
            return;
        };
        let overlaps = |other: Address, width: u8| {
            other.entry != address.entry
                || (other.offset < end
                    && other.offset.saturating_add(width.into()) > address.offset)
        };
        for slot in layout.first..MAX_ARGUMENTS {
            if overlaps(layout.incoming(slot), layout.word) {
                self.pristine &= !(1 << slot);
            }
        }
        self.cells
            .retain(|&key, (_, _, width)| !overlaps(key, *width));
        if matches!(size, 1 | 2 | 4 | 8)
            && size <= layout.word
            && let Some(values) = values
            && self.cells.len() < 64
        {
            self.cells.insert(address, (values, site, size));
        }
    }

    pub fn outgoing(&self, layout: Layout, slot: usize) -> Option<&(Stored, Option<Transfer>, u8)> {
        let sp = self.bases.get(layout.sp)?;
        let addr = sp.add(layout.home + (slot - layout.first) as i64 * i64::from(layout.word))?;
        // Never reinterpret the saved return address or untouched entry
        // arguments as outgoing values.
        if !addr.entry || addr.offset > -i64::from(layout.word) {
            return None;
        }
        self.cells.get(&addr)
    }
}
