//! The value stack a procedure's body works on: how deep it is before each
//! instruction, and which slots each call consumes.
//!
//! Every local, temporary and call argument lives on one stack, addressed from
//! the procedure's frame base: the body's own slots are `s+1` upward. Its
//! height changes by rule (`uPSRuntime.pas`): `PushType`, `Push` and `PushVar`
//! add a slot, `Pop` removes one, and the pop-and-goto forms remove one or two
//! before jumping. A call changes nothing: the caller pushes its arguments,
//! and pops them itself afterwards. The compiler keeps the height the same on
//! every path into an instruction, which is what lets a slot be named by its
//! offset at all - so a path that disagrees is a malformed procedure, not one
//! to guess about.
//!
//! An exception handler section runs at the height its `try` recorded: the
//! runtime saves the stack size at `PushExceptionHandler` and restores it on
//! entering the finally or except code (`uPSRuntime.pas`, `cm_puexh`).

use std::collections::VecDeque;

use crate::{
    bytecode::{Instruction, ProcDisasm},
    error::Error,
    opcode::Opcode,
};

/// The stack height before each instruction of one procedure, and which
/// instruction pushed each slot then live.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackMap {
    /// Height before instruction `i` (the number of the body's own slots
    /// live), or `None` for an instruction no path reaches.
    heights: Vec<Option<u32>>,
    /// For each instruction, the instruction that pushed each live slot, `s+1`
    /// first: `None` where two paths reaching it disagree about which push
    /// made a slot. Empty for an instruction no path reaches.
    owners: Vec<Vec<Option<usize>>>,
    /// For each instruction, the instructions control reaches next, every edge
    /// the heights were followed along. Empty for an instruction no path
    /// reaches.
    successors: Vec<Vec<usize>>,
    /// Whether an instruction lies within a `try` ([`protected`]): an exception
    /// raised there unwinds the stack to the height the `try` saved.
    protected: Vec<bool>,
}

/// The stack slots one call consumes: the top `count` of the caller's.
///
/// The callee sees them from its own frame base downward, the topmost as
/// `s-1` ([`Signature::slot`](crate::signature::Signature::slot) says what
/// each is to it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallSlots {
    /// The lowest slot the call consumes, as the caller addresses it (`s+n`).
    pub first: u32,
    /// How many slots, up to the top of the caller's stack.
    pub count: u32,
}

impl CallSlots {
    /// The caller's offset of the slot the callee addresses as `s-depth`
    /// (`depth` from 1), or `None` below the call's slots.
    #[must_use]
    pub fn caller_offset(&self, depth: u32) -> Option<u32> {
        if depth == 0 || depth > self.count {
            return None;
        }
        self.first.checked_add(self.count)?.checked_sub(depth)
    }
}

impl StackMap {
    /// Computes the height before each instruction of `disasm`.
    ///
    /// # Errors
    ///
    /// [`Error::StackImbalance`] when two paths reach an instruction at
    /// different heights, or a pop would take the stack below the frame base.
    pub fn of(disasm: &ProcDisasm<'_>) -> Result<Self, Error> {
        let instructions = &disasm.instructions;
        let index_of = |offset: u32| instructions.iter().position(|i| i.offset == offset);
        let mut heights: Vec<Option<u32>> = vec![None; instructions.len()];
        let mut owners: Vec<Vec<Option<usize>>> = vec![Vec::new(); instructions.len()];
        let mut successors: Vec<Vec<usize>> = vec![Vec::new(); instructions.len()];
        let mut work: VecDeque<(usize, Vec<Option<usize>>)> = VecDeque::new();
        if !instructions.is_empty() {
            work.push_back((0usize, Vec::new()));
        }
        while let Some((index, arriving)) = work.pop_front() {
            let height =
                u32::try_from(arriving.len()).map_err(|_| imbalance(instructions.get(index)))?;
            let (Some(slot), Some(known)) = (heights.get_mut(index), owners.get_mut(index)) else {
                continue;
            };
            match *slot {
                Some(recorded) if recorded != height => {
                    return Err(imbalance(instructions.get(index)));
                }
                Some(_) => {
                    // Another path: a slot two pushes may have made is owned
                    // by neither, and only a change is worth propagating.
                    let mut changed = false;
                    for (owner, other) in known.iter_mut().zip(&arriving) {
                        if owner.is_some() && owner != other {
                            *owner = None;
                            changed = true;
                        }
                    }
                    if !changed {
                        continue;
                    }
                }
                None => {
                    *slot = Some(height);
                    *known = arriving;
                }
            }
            let Some(instruction) = instructions.get(index) else {
                continue;
            };
            let before = owners.get(index).cloned().unwrap_or_default();
            let after = owners_after(instruction, index, &before)?;
            let fallthrough = index
                .checked_add(1)
                .filter(|next| *next < instructions.len());
            let to = |target: Option<u32>| target.and_then(index_of);
            // Where control goes next, and the slots it takes there.
            let mut next: Vec<(usize, Vec<Option<usize>>)> = Vec::new();
            let mut go = |target: Option<usize>, stack: Vec<Option<usize>>| {
                if let Some(target) = target {
                    next.push((target, stack));
                }
            };
            match &instruction.opcode {
                Opcode::Return => {}
                Opcode::Goto { .. } | Opcode::PopAndGoto { .. } | Opcode::Pop2AndGoto { .. } => {
                    go(to(instruction.branch_target()), after);
                }
                Opcode::CondGoto { .. } | Opcode::CondNotGoto { .. } | Opcode::FlagGoto { .. } => {
                    go(to(instruction.branch_target()), after.clone());
                    go(fallthrough, after);
                }
                // The end of a `try` section continues where the runtime sends
                // it, not into the next section.
                Opcode::PopExceptionHandler { .. } => match disasm.handler_exit(index) {
                    Some(exit) => go(to(Some(exit)), after),
                    None => go(fallthrough, after),
                },
                Opcode::PushExceptionHandler { .. } => {
                    // Each section starts at the height the `try` saved.
                    for target in instruction.branch_targets() {
                        go(to(target), before.clone());
                    }
                    go(fallthrough, after);
                }
                _ => go(fallthrough, after),
            }
            if let Some(edges) = successors.get_mut(index) {
                *edges = next.iter().map(|(target, _)| *target).collect();
            }
            work.extend(next);
        }
        Ok(Self {
            heights,
            owners,
            successors,
            protected: protected(disasm),
        })
    }

    /// The instruction that pushed stack slot `s+offset` (`offset` from 1),
    /// live before instruction `index`.
    ///
    /// A slot's offset names a different variable at different points: a body
    /// pops a temporary and pushes another at the same height, of another
    /// type. The push that made it is the variable's identity. `None` when
    /// the slot is not live there, the instruction is unreachable, or two paths
    /// reaching it disagree about which push made the slot - which the compiler
    /// never emits, and which is not guessed at.
    #[must_use]
    pub fn slot_owner(&self, index: usize, offset: u32) -> Option<usize> {
        let position = usize::try_from(offset).ok()?.checked_sub(1)?;
        self.owners.get(index)?.get(position).copied().flatten()
    }

    /// Whether the slot the push at `push` makes is one of the body's own
    /// variables rather than a temporary: nothing control reaches after the
    /// push pops its slot or makes it another push's, so it lives until the
    /// runtime unwinds the frame at the return. A procedure's locals are pushed so, at its
    /// start; an argument pushed for a call, or a value an expression holds
    /// for its operator, is popped by the body and is no variable of it.
    ///
    /// "After" follows control, not layout: a pop a backward branch reaches is
    /// a pop. A push inside a `try` is never a local, since an exception the
    /// `try` handles discards it, and neither is one two paths disagree about
    /// further on. `false` for an instruction that pushes nothing or that no
    /// path reaches.
    #[must_use]
    pub fn is_local(&self, push: usize) -> bool {
        let Some(position) = self
            .height_before(push)
            .and_then(|height| usize::try_from(height).ok())
        else {
            return false;
        };
        let owned = |index: usize| {
            self.owners
                .get(index)
                .and_then(|owners| owners.get(position))
                .copied()
                .flatten()
                == Some(push)
        };
        if self.protected.get(push).copied().unwrap_or(true)
            || self.successors.get(push).is_none_or(Vec::is_empty)
        {
            return false;
        }
        // A slot is the push's only along paths from it: a merge that disputes
        // it owns it no more. So the instructions control reaches after the
        // push with the slot intact are those that hold it, and none drops it
        // when each passes it on to everything it leads to. From the push
        // round to it again: a temporary is refused at its pop, a few steps on.
        let count = self.owners.len();
        (push..count)
            .chain(0..push)
            .filter(|index| *index == push || owned(*index))
            .all(|index| {
                self.successors
                    .get(index)
                    .is_none_or(|edges| edges.iter().all(|next| owned(*next)))
            })
    }

    /// The height before instruction `index`, or `None` when no path reaches
    /// it.
    #[must_use]
    pub fn height_before(&self, index: usize) -> Option<u32> {
        self.heights.get(index).copied().flatten()
    }

    /// The slots the call at `index` consumes.
    ///
    /// `exact` is the count when the callee's declaration states every
    /// parameter - an internal procedure's
    /// ([`Signature::slot_count`](crate::signature::Signature::slot_count)). An
    /// external one's cannot: the compiler's own intrinsics (`Length`,
    /// `SetArrayLength` and the like) accept any type and list no parameters,
    /// which reads the same as a host function that takes none. For those the
    /// pops that follow the call decide, since the caller pops exactly what it
    /// pushed for the call, and nothing else, right after it
    /// (`uPSCompiler.pas`, `ProcessVarFunction`). `None` when the instruction
    /// is not a call, is unreachable, or the count exceeds the stack.
    #[must_use]
    pub fn call_slots(
        &self,
        disasm: &ProcDisasm<'_>,
        index: usize,
        exact: Option<usize>,
    ) -> Option<CallSlots> {
        let instruction = disasm.instructions.get(index)?;
        if !matches!(
            instruction.opcode,
            Opcode::Call { .. } | Opcode::CallVar { .. }
        ) {
            return None;
        }
        let height = self.height_before(index)?;
        let count = match exact {
            Some(count) => count,
            None => disasm
                .instructions
                .iter()
                .skip(index.checked_add(1)?)
                .take_while(|next| matches!(next.opcode, Opcode::Pop))
                .count(),
        };
        let count = u32::try_from(count).ok()?;
        let first = height.checked_sub(count)?.checked_add(1)?;
        Some(CallSlots { first, count })
    }
}

/// The live slots' owners after `instruction`, the one at `index`, runs with
/// `before` live: a push adds a slot it owns, a pop removes the top.
fn owners_after(
    instruction: &Instruction<'_>,
    index: usize,
    before: &[Option<usize>],
) -> Result<Vec<Option<usize>>, Error> {
    let pop = |n: usize| {
        let kept = before
            .len()
            .checked_sub(n)
            .ok_or_else(|| imbalance(Some(instruction)))?;
        Ok(before.get(..kept).map(<[_]>::to_vec).unwrap_or_default())
    };
    match instruction.opcode {
        Opcode::PushType { .. } | Opcode::Push { .. } | Opcode::PushVar { .. } => {
            let mut after = before.to_vec();
            after.push(Some(index));
            Ok(after)
        }
        Opcode::Pop | Opcode::PopAndGoto { .. } => pop(1),
        Opcode::Pop2AndGoto { .. } => pop(2),
        _ => Ok(before.to_vec()),
    }
}

/// Whether each instruction of `disasm` lies within a `try`, from its body to
/// where control continues once it is done ([`Try`](crate::bytecode::Try)). A
/// `try` with no end, or one before its body, which the compiler never writes,
/// is taken to protect the rest of the procedure: that can only make a slot
/// less of a local, never more.
fn protected(disasm: &ProcDisasm<'_>) -> Vec<bool> {
    let instructions = &disasm.instructions;
    let count = instructions.len();
    // Opened minus closed regions at each index, as a difference array, so
    // nested `try`s cost one step each rather than their length.
    let mut delta = vec![0i64; count.saturating_add(1)];
    for region in disasm.tries() {
        let first = instructions.partition_point(|i| i.offset < region.body);
        let last = region
            .end
            .filter(|end| *end >= region.body)
            .map_or(count, |end| {
                instructions.partition_point(|i| i.offset < end)
            });
        if first < last {
            if let Some(open) = delta.get_mut(first) {
                *open = open.saturating_add(1);
            }
            if let Some(close) = delta.get_mut(last) {
                *close = close.saturating_sub(1);
            }
        }
    }
    let mut depth = 0i64;
    delta
        .iter()
        .take(count)
        .map(|change| {
            depth = depth.saturating_add(*change);
            depth > 0
        })
        .collect()
}

fn imbalance(instruction: Option<&Instruction<'_>>) -> Error {
    Error::StackImbalance {
        offset: instruction.map_or(0, |i| i.offset),
    }
}

impl ProcDisasm<'_> {
    /// The stack height before each instruction ([`StackMap`]).
    ///
    /// # Errors
    ///
    /// [`Error::StackImbalance`] when the body's paths disagree about it.
    pub fn stack_map(&self) -> Result<StackMap, Error> {
        StackMap::of(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        header::INVALID_VAL,
        opcode::ExceptionHandlerEnd,
        operand::{Operand, VarRef},
        signature::Signature,
    };

    /// A body of `opcodes`, one byte each, from offset 0x100.
    fn body(opcodes: Vec<Opcode<'static>>) -> ProcDisasm<'static> {
        let instructions = opcodes
            .into_iter()
            .zip(0x100u32..)
            .map(|(opcode, offset)| Instruction {
                offset,
                opcode,
                next_offset: offset + 1,
            })
            .collect();
        ProcDisasm {
            proc_index: 0,
            bytecode_offset: 0x100,
            instructions,
        }
    }

    fn slot(n: i64) -> Operand<'static> {
        Operand::Var(VarRef::Stack(n))
    }

    /// `SCALE(6, 7)` as `code.iss` compiles it: two argument temporaries and a
    /// result reference above one local, the call, then three pops.
    #[test]
    fn a_call_consumes_the_slots_its_declaration_names() {
        let disasm = body(vec![
            Opcode::PushType { type_no: 11 }, // s+1 Total
            Opcode::PushType { type_no: 11 }, // s+2 Factor = 7
            Opcode::PushType { type_no: 11 }, // s+3 Value = 6
            Opcode::PushVar { var: slot(1) }, // s+4 -> result into Total
            Opcode::Call { proc_no: 2 },
            Opcode::Pop,
            Opcode::Pop,
            Opcode::Pop,
            Opcode::Return,
        ]);
        let map = disasm.stack_map().unwrap();
        assert_eq!(map.height_before(4), Some(4));
        assert_eq!(map.height_before(8), Some(1));
        let scale = Signature::of_internal(b"11 @11 @11").unwrap();
        let call = map
            .call_slots(&disasm, 4, Some(scale.slot_count()))
            .unwrap();
        assert_eq!(call, CallSlots { first: 2, count: 3 });
        // The callee's s-1 is the result reference, s-2 the first parameter.
        assert_eq!(call.caller_offset(1), Some(4));
        assert_eq!(call.caller_offset(2), Some(3));
        assert_eq!(call.caller_offset(3), Some(2));
        assert_eq!(call.caller_offset(4), None);
    }

    /// An intrinsic declares no parameters; the pops after it count them.
    #[test]
    fn an_intrinsics_slots_are_the_pops_after_it() {
        let disasm = body(vec![
            Opcode::PushType { type_no: 11 },
            Opcode::PushType { type_no: 0 },
            Opcode::Call { proc_no: 7 },
            Opcode::Pop,
            Opcode::Pop,
            Opcode::Return,
        ]);
        let map = disasm.stack_map().unwrap();
        assert_eq!(
            map.call_slots(&disasm, 2, None),
            Some(CallSlots { first: 1, count: 2 })
        );
    }

    /// Two paths reaching one instruction at different heights are a malformed
    /// body, never averaged: a slot's offset would name two variables.
    #[test]
    fn paths_that_disagree_about_the_height_are_refused() {
        let disasm = body(vec![
            Opcode::CondGoto {
                offset: 1, // to 0x102, skipping the push
                cond: slot(-1),
            },
            Opcode::PushType { type_no: 11 },
            Opcode::Nop,
            Opcode::Return,
        ]);
        assert_eq!(
            disasm.stack_map(),
            Err(Error::StackImbalance { offset: 0x102 })
        );
        let underflow = body(vec![Opcode::Pop, Opcode::Return]);
        assert_eq!(
            underflow.stack_map(),
            Err(Error::StackImbalance { offset: 0x100 })
        );
    }

    /// **A slot's identity is the push that made it.** `s+1` holds a Boolean
    /// temporary, is popped, and holds an integer one: two variables at one
    /// offset. A push before a branch owns its slot on both arms and where
    /// they meet again.
    #[test]
    fn a_slot_is_owned_by_the_push_that_made_it() {
        let disasm = body(vec![
            Opcode::PushType { type_no: 28 }, // 0: s+1, a Boolean
            Opcode::Pop,                      // 1
            Opcode::PushType { type_no: 11 }, // 2: s+1, an integer
            Opcode::CondGoto {
                offset: 1, // to 0x105, over the nop
                cond: slot(1),
            },
            Opcode::Nop,    // 4
            Opcode::Pop,    // 5
            Opcode::Return, // 6
        ]);
        let map = disasm.stack_map().unwrap();
        assert_eq!(map.slot_owner(1, 1), Some(0), "the Boolean's");
        assert_eq!(
            map.slot_owner(3, 1),
            Some(2),
            "the integer's, at one offset"
        );
        assert_eq!(map.slot_owner(5, 1), Some(2), "and where the arms meet");
        assert_eq!(map.slot_owner(6, 1), None, "popped");
        assert_eq!(map.slot_owner(3, 2), None, "never pushed");
    }
    /// **A slot no instruction after its push pops is the body's own.** A
    /// local pushed at the start lives to the return; a temporary pushed for
    /// a call is popped after it, and so is no variable of the body, nor is
    /// the next one pushed at the same height. A `Pop` pushes nothing.
    #[test]
    fn a_slot_nothing_pops_is_a_local() {
        let disasm = body(vec![
            Opcode::PushType { type_no: 11 }, // 0: s+1, a local
            Opcode::PushType { type_no: 28 }, // 1: s+2, a temporary
            Opcode::Pop,                      // 2
            Opcode::PushType { type_no: 11 }, // 3: s+2, another temporary
            Opcode::Pop,                      // 4
            Opcode::Return,                   // 5
        ]);
        let map = disasm.stack_map().unwrap();
        assert!(map.is_local(0), "the local");
        assert!(!map.is_local(1), "popped");
        assert!(!map.is_local(3), "popped too");
        assert!(!map.is_local(2), "a pop makes no slot");
    }

    /// **"After" the push follows control, not layout.** A pop laid out
    /// before the push, which a backward branch reaches, pops it.
    #[test]
    fn a_pop_a_backward_branch_reaches_pops_the_slot() {
        let disasm = body(vec![
            Opcode::Goto { offset: 2 },       // 0: to 3
            Opcode::Pop,                      // 1: pops the push at 3
            Opcode::Return,                   // 2
            Opcode::PushType { type_no: 11 }, // 3
            Opcode::Goto { offset: -4 },      // 4: back to 1
        ]);
        let map = disasm.stack_map().unwrap();
        assert_eq!(map.height_before(2), Some(0), "popped before the return");
        assert!(!map.is_local(3), "popped at 1");
    }

    /// **A slot two paths disagree about is neither push's,** even where the
    /// paths meet before one of them in layout.
    #[test]
    fn a_slot_two_pushes_make_is_neither_ones_local() {
        let disasm = body(vec![
            Opcode::CondGoto {
                offset: 3, // 0: to 4
                cond: slot(-1),
            },
            Opcode::PushType { type_no: 11 }, // 1: one path's s+1
            Opcode::Nop,                      // 2: the paths meet
            Opcode::Return,                   // 3
            Opcode::PushType { type_no: 28 }, // 4: the other's s+1
            Opcode::Goto { offset: -4 },      // 5: to 2
        ]);
        let map = disasm.stack_map().unwrap();
        assert_eq!(map.slot_owner(2, 1), None, "disputed");
        assert!(!map.is_local(1), "disputed further on");
        assert!(!map.is_local(4), "disputed further back");
    }

    /// **A loop's temporary is popped every time round,** though the push
    /// that makes it runs again.
    #[test]
    fn a_temporary_a_loop_pushes_again_is_no_local() {
        let disasm = body(vec![
            Opcode::PushType { type_no: 11 }, // 0: a local
            Opcode::PushType { type_no: 28 }, // 1: the loop's temporary
            Opcode::CondGoto {
                offset: 2, // 2: to 5
                cond: slot(2),
            },
            Opcode::Pop,                 // 3
            Opcode::Goto { offset: -4 }, // 4: back to 1
            Opcode::Return,              // 5
        ]);
        let map = disasm.stack_map().unwrap();
        assert!(map.is_local(0), "the local");
        assert!(!map.is_local(1), "popped at 3");
    }

    /// **A push inside a `try` is no local:** the exception the `try` handles
    /// unwinds the stack past it, though the path that exits from the body
    /// keeps it to the return. A local pushed before the `try` lives through
    /// every section.
    #[test]
    fn a_push_inside_a_try_is_no_local() {
        let disasm = body(vec![
            Opcode::PushType { type_no: 11 }, // 0: a local
            Opcode::PushExceptionHandler {
                finally_offset: INVALID_VAL,
                exception_offset: 3, // 1: except at 5
                finally2_offset: INVALID_VAL,
                end_of_block: 5, // end at 7
            },
            Opcode::PushType { type_no: 28 }, // 2: in the body
            Opcode::Return,                   // 3: `Exit` from the body
            Opcode::PopExceptionHandler {
                position: ExceptionHandlerEnd::EndOfBlock,
            }, // 4: unreachable
            Opcode::Nop,                      // 5: the except section
            Opcode::PopExceptionHandler {
                position: ExceptionHandlerEnd::EndOfExcept,
            }, // 6: to 7
            Opcode::Return,                   // 7
        ]);
        let map = disasm.stack_map().unwrap();
        assert!(map.is_local(0), "the local");
        assert!(!map.is_local(2), "inside the try");
    }

    /// **A `try` with no end protects the rest of the body:** where its
    /// extent is unknown, a push after it is taken to be inside it.
    #[test]
    fn a_try_with_no_end_protects_the_rest() {
        let disasm = body(vec![
            Opcode::PushExceptionHandler {
                finally_offset: INVALID_VAL,
                exception_offset: 2, // 0: except at 3
                finally2_offset: INVALID_VAL,
                end_of_block: INVALID_VAL,
            },
            Opcode::PushType { type_no: 11 }, // 1
            Opcode::Return,                   // 2
            Opcode::Return,                   // 3: the except section
        ]);
        let map = disasm.stack_map().unwrap();
        assert!(!map.is_local(1));
    }

    /// **Degenerate pushes are no locals:** one that falls off the end of the
    /// body, and an index past it.
    #[test]
    fn a_push_nothing_follows_is_no_local() {
        let disasm = body(vec![Opcode::PushType { type_no: 11 }]);
        let map = disasm.stack_map().unwrap();
        assert!(!map.is_local(0), "nothing after it");
        assert!(!map.is_local(1), "past the end");
    }
}
