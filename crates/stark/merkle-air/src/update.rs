//! The account-update AIR: one account moving from an old state root to a new
//! one.
//!
//! This is the piece a transfer is built from twice, once for the sender and
//! once for the recipient. It proves, against a public old root and new root:
//! the old leaf is at the public index under the old root; the new leaf is at
//! the same index under the new root, reached through the *same* siblings; the
//! two leaves differ only as a credit, a debit and a counter step allow; and
//! the new balance has not wrapped around the field.
//!
//! ## Shape
//!
//! Sixty-four rows, which is a power of two, so the row-kind markers stay
//! periodic and no preprocessed trace is needed:
//!
//! ```text
//!   0  old leaf, first compression      1  new leaf, first compression
//!   2  old leaf, second compression     3  new leaf, second compression
//!   4  old path, level 0                5  new path, level 0
//!   ...                                 ...
//!  62  old path, level 29              63  new path, level 29
//! ```
//!
//! Even rows work the old side, odd rows the new, and each row's permutation
//! output goes to the next row's value for *its own* side while the other side
//! is carried. That is what keeps everything a single row apart: the old leaf's
//! first compression is two rows from its second, but only one carry hop from
//! it, because the new row in between leaves the old side alone.
//!
//! Interleaving is not decoration. The two paths must use the same siblings, or
//! a prover could move the leaf, and a sibling held across thirty rows would be
//! thirty digests of columns. Adjacent, it is one.
//!
//! ## The balance, without a lookup argument
//!
//! Balances are two thirty-bit limbs, so `old + credit = new + debit` needs a
//! borrow and a range check on the new limbs; without one a prover could claim
//! a limb of `l - d + 2^30` and mint. A thirty-bit range check usually wants a
//! lookup table, which uni-stark has no second table for. It is free here
//! instead: the sixty bits go one per row into the sixty-four rows the hashing
//! already needs, accumulated against a periodic column of powers of two and
//! compared against the limb when the thirtieth arrives.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest};
use qbtc_l2_state::limbs::{LIMB_BITS, PKH_LIMBS, pkh_to_limbs};
use qbtc_l2_state::state::{Account, LEAF_ELEMS, StateTree};

use crate::perm::{self, DIGEST, WIDTH};

/// Levels in the state tree.
pub const PATH_LEVELS: usize = 30;

/// Compressions one leaf costs: twenty elements in three eight-element chunks.
pub const LEAF_COMPRESSIONS: usize = 2;

/// Rows one account update occupies.
pub const ROWS: usize = 2 * (LEAF_COMPRESSIONS + PATH_LEVELS);

/// The first path row.
pub const FIRST_PATH_ROW: usize = 2 * LEAF_COMPRESSIONS;

/// Limbs a balance takes.
pub const BALANCE_LIMBS: usize = 2;

/// Bits the range check has to cover: every limb of the new balance.
pub const RANGE_BITS: usize = BALANCE_LIMBS * LIMB_BITS as usize;

/// The old side's running value entering this row: a leaf-hash intermediate,
/// then the digest climbing the old path.
pub const OLD: usize = 0;

/// The same for the new side.
pub const NEW: usize = OLD + DIGEST;

/// The sibling at this level, written on an old row and carried to the new row
/// beside it so both paths use it.
pub const SIB: usize = NEW + DIGEST;

/// Which side the running digest sits on at this level. Shared by the pair.
pub const BIT: usize = SIB + DIGEST;

/// The part of the account index not yet consumed.
pub const IDX: usize = BIT + 1;

/// A bit of the new balance, one per row.
pub const RBIT: usize = IDX + 1;

/// Those bits accumulated against their weights.
pub const RACC: usize = RBIT + 1;

/// The new balance's limbs, carried so the range check has something to compare
/// against when its bits run out.
pub const NEW_LIMB: usize = RACC + 1;

/// The borrow between the balance's two limbs. Constrained to -1, 0 or 1.
pub const BORROW: usize = NEW_LIMB + BALANCE_LIMBS;

/// Where the permutation's own columns start.
pub const PERM: usize = BORROW + 1;

/// The permutation's inputs.
pub const INPUTS: usize = PERM;

/// Total columns.
pub const WIDTH_COLS: usize = PERM + perm::COLUMNS;

/// The digest this row's permutation produced.
pub const fn output() -> usize {
    perm::output(PERM)
}

/// Public values every kind carries, in order: old root, new root, credit,
/// debit, counter step, index.
pub const PUBLIC: usize = 2 * DIGEST + 2 * BALANCE_LIMBS + 2;

/// Where the account's counter sits in the leaf.
pub const COUNTER: usize = BALANCE_LIMBS;

/// Where the L2 key tree root starts in the leaf, and where the owner's key
/// hash starts after it.
pub const AUTH: usize = COUNTER + 1;
pub const OWNER: usize = AUTH + DIGEST;

/// Owner limbs in the leaf's first block; the rest are in its last block.
pub const OWNER_IN_FIRST: usize = WIDTH - OWNER;

/// What an update is for. The kind fixes the AIR, so a verifier knows from the
/// key it checks against which rules the proof obeyed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// Credit, debit and counter step as the public values say; nothing else
    /// about the account changes. A transfer's two halves, and a deposit into
    /// an account that already exists.
    #[default]
    Plain,
    /// A live single exit (section 25.8): the whole balance leaves, the
    /// counter steps by one, and the counter before the step is public so L1
    /// can match it against the FORCE ticket's snapshot.
    LiveExit,
    /// A deposit that opens an account: the old leaf is the empty leaf, and
    /// the new one carries the key tree root and owner the ticket named.
    Create,
}

impl Kind {
    /// Public values past [`PUBLIC`].
    pub const fn extra_public(self) -> usize {
        match self {
            Kind::Plain => 0,
            Kind::LiveExit => 1,
            Kind::Create => DIGEST + PKH_LIMBS,
        }
    }
}

/// What the update is allowed to change about the account.
#[derive(Clone, Copy, Debug, Default)]
pub struct Delta {
    /// Added to the balance.
    pub credit: u64,
    /// Taken from it.
    pub debit: u64,
    /// Added to the leaf counter, so one for a sender and zero otherwise.
    pub counter_step: u32,
}

/// Proves one account's move from the old root to the new root.
#[derive(Clone, Copy, Debug, Default)]
pub struct UpdateAir {
    kind: Kind,
}

impl UpdateAir {
    /// The plain update.
    pub const fn new() -> Self {
        Self { kind: Kind::Plain }
    }

    pub const fn of(kind: Kind) -> Self {
        Self { kind }
    }

    pub const fn kind(&self) -> Kind {
        self.kind
    }
}

/// Which kind of row this is.
struct Marks<E> {
    /// A leaf hash's first compression.
    leaf_first: E,
    /// Its second.
    leaf_second: E,
    /// A path row.
    path: E,
    /// The new side rather than the old.
    new_side: E,
    /// The first path row, where the index has to be the public one.
    path_first: E,
    /// The last old row and the last new row, where the roots are checked.
    old_last: E,
    new_last: E,
    /// The weight this row's range bit carries.
    weight: E,
    /// The rows where a limb's bits have all arrived.
    limb_end: Vec<E>,
}

impl<E: Clone> Marks<E> {
    fn read(values: &[E]) -> Self {
        Self {
            leaf_first: values[0].clone(),
            leaf_second: values[1].clone(),
            path: values[2].clone(),
            new_side: values[3].clone(),
            path_first: values[4].clone(),
            old_last: values[5].clone(),
            new_last: values[6].clone(),
            weight: values[7].clone(),
            limb_end: values[8..8 + BALANCE_LIMBS].to_vec(),
        }
    }
}

impl BaseAir<F> for UpdateAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (OLD..OLD + 2 * DIGEST)
            .chain(SIB..SIB + DIGEST)
            .chain([BIT, IDX, RACC])
            .chain(NEW_LIMB..NEW_LIMB + BALANCE_LIMBS)
            .chain(INPUTS..INPUTS + WIDTH)
            .collect()
    }

    fn num_periodic_columns(&self) -> usize {
        8 + BALANCE_LIMBS
    }

    fn periodic_columns(&self) -> std::borrow::Cow<'_, [Vec<F>]> {
        let mark = |f: &dyn Fn(usize) -> bool| {
            (0..ROWS)
                .map(|row| if f(row) { F::ONE } else { F::ZERO })
                .collect::<Vec<F>>()
        };
        let limb_bits = LIMB_BITS as usize;
        let mut columns = vec![
            mark(&|row| row < 2),
            mark(&|row| (2..4).contains(&row)),
            mark(&|row| row >= FIRST_PATH_ROW),
            mark(&|row| row % 2 == 1),
            mark(&|row| row == FIRST_PATH_ROW),
            mark(&|row| row == ROWS - 2),
            mark(&|row| row == ROWS - 1),
            // One bit of the new balance per row, low limb first.
            (0..ROWS)
                .map(|row| {
                    if row < RANGE_BITS {
                        F::from_u64(1 << (row % limb_bits))
                    } else {
                        F::ZERO
                    }
                })
                .collect(),
        ];
        for limb in 0..BALANCE_LIMBS {
            let last = (limb + 1) * limb_bits - 1;
            columns.push(mark(&|row| row == last));
        }
        std::borrow::Cow::Owned(columns)
    }

    fn num_public_values(&self) -> usize {
        PUBLIC + self.kind.extra_public()
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for UpdateAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();

        let mark = Marks::<AB::Expr>::read(
            &builder.periodic_values().iter().map(|&v| v.into()).collect::<Vec<_>>(),
        );
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let old_root = &public[..DIGEST];
        let new_root = &public[DIGEST..2 * DIGEST];
        let credit = &public[2 * DIGEST..2 * DIGEST + BALANCE_LIMBS];
        let debit = &public[2 * DIGEST + BALANCE_LIMBS..2 * DIGEST + 2 * BALANCE_LIMBS];
        let counter_step = public[2 * DIGEST + 2 * BALANCE_LIMBS].clone();
        let index = public[2 * DIGEST + 2 * BALANCE_LIMBS + 1].clone();
        let extra = &public[PUBLIC..];
        let kind = self.kind;

        let at = |row: &[AB::Var], col: usize, i: usize| -> AB::Expr { row[col + i].into() };
        let out = |row: &[AB::Var], i: usize| -> AB::Expr { row[output() + i].into() };
        let limb_scale = AB::Expr::from_u64(1 << LIMB_BITS);

        perm::eval(builder, &local, PERM);

        let new_side = mark.new_side.clone();
        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());
        let rbit: AB::Expr = local[RBIT].into();
        builder.assert_bool(rbit.clone());

        // The value this row works with: the new side on odd rows, the old on
        // even ones.
        let side = |i: usize| -> AB::Expr {
            new_side.clone() * at(&local, NEW, i)
                + (AB::Expr::ONE - new_side.clone()) * at(&local, OLD, i)
        };

        // --- the leaf hash ---------------------------------------------------
        //
        // Twenty elements in three chunks: the first two are compressed
        // together, the third into the result. The account's fields are the
        // witness here, so the first compression's inputs are unconstrained;
        // what ties them down is that the digest they produce has to climb to
        // the public root.
        for i in 0..DIGEST {
            // The second compression takes the first's result, which arrived
            // through this side's carry.
            builder.assert_zero(
                mark.leaf_second.clone() * (at(&local, INPUTS, i) - side(i)),
            );
        }
        // The last chunk is four elements, so the rest of the block is padding
        // and has to be zero, or a prover could hide a second preimage there.
        for i in LEAF_ELEMS - 2 * DIGEST..DIGEST {
            builder.assert_zero(mark.leaf_second.clone() * at(&local, INPUTS + DIGEST, i));
        }

        // --- what the update may change --------------------------------------
        //
        // Stated on the old leaf's first row, where the next row holds the new
        // leaf's own fields.
        {
            let gate = mark.leaf_first.clone() * (AB::Expr::ONE - new_side.clone());
            if kind == Kind::Create {
                // The old leaf is the empty one: every element of its first
                // block is zero (the last block is checked below), so this
                // cannot overwrite an account, not even one with nothing in
                // it, whose owner and counter are still set.
                for i in 0..WIDTH {
                    builder.assert_zero(gate.clone() * at(&local, INPUTS, i));
                }
                // The new leaf takes the key tree root and the owner limbs
                // of its first block from the public values.
                for i in 0..DIGEST {
                    builder.assert_zero(
                        gate.clone() * (at(&next, INPUTS, AUTH + i) - extra[i].clone()),
                    );
                }
                for i in 0..OWNER_IN_FIRST {
                    builder.assert_zero(
                        gate.clone() * (at(&next, INPUTS, OWNER + i) - extra[DIGEST + i].clone()),
                    );
                }
            } else {
                // Ownership and the L2 key tree do not move, so every field
                // after the balance and the counter is equal across the two
                // leaves.
                for i in BALANCE_LIMBS + 1..WIDTH {
                    builder.assert_zero(
                        gate.clone() * (at(&next, INPUTS, i) - at(&local, INPUTS, i)),
                    );
                }
            }
            if kind == Kind::LiveExit {
                // The whole balance leaves: the new limbs are zero, so with
                // no credit the public debit is the old balance exactly.
                for limb in 0..BALANCE_LIMBS {
                    builder.assert_zero(gate.clone() * at(&next, INPUTS, limb));
                    builder.assert_zero(gate.clone() * credit[limb].clone());
                }
                builder.assert_zero(gate.clone() * (counter_step.clone() - AB::Expr::ONE));
                // The counter before the step, for the FORCE snapshot.
                builder.assert_zero(gate.clone() * (at(&local, INPUTS, COUNTER) - extra[0].clone()));
            }
            if kind == Kind::Create {
                // A deposit only adds, and a new account starts at counter 0.
                for limb in 0..BALANCE_LIMBS {
                    builder.assert_zero(gate.clone() * debit[limb].clone());
                }
                builder.assert_zero(gate.clone() * counter_step.clone());
            }
            // The counter steps by one for a sender and not at all otherwise.
            builder.assert_zero(
                gate.clone()
                    * (at(&next, INPUTS, BALANCE_LIMBS)
                        - at(&local, INPUTS, BALANCE_LIMBS)
                        - counter_step),
            );
            // old + credit = new + debit, limb by limb. The borrow is in
            // {-1, 0, 1}: the low limbs are each under 2^30, so their
            // difference cannot reach two scales.
            let borrow: AB::Expr = local[BORROW].into();
            builder.assert_zero(
                gate.clone()
                    * borrow.clone()
                    * (borrow.clone() - AB::Expr::ONE)
                    * (borrow.clone() + AB::Expr::ONE),
            );
            builder.assert_zero(
                gate.clone()
                    * (at(&local, INPUTS, 0) + credit[0].clone()
                        - at(&next, INPUTS, 0)
                        - debit[0].clone()
                        - borrow.clone() * limb_scale.clone()),
            );
            // No carry out of the top limb, which is the overflow check.
            builder.assert_zero(
                gate.clone()
                    * (at(&local, INPUTS, 1) + credit[1].clone() - at(&next, INPUTS, 1)
                        - debit[1].clone()
                        + borrow),
            );
            // Hand the new limbs to the range check, which finishes long after
            // this row.
            for limb in 0..BALANCE_LIMBS {
                builder.assert_zero(
                    gate.clone() * (at(&local, NEW_LIMB, limb) - at(&next, INPUTS, limb)),
                );
            }
        }

        // --- the two paths ---------------------------------------------------
        for i in 0..DIGEST {
            let left = at(&local, INPUTS, i);
            let right = at(&local, INPUTS + DIGEST, i);
            let sib = at(&local, SIB, i);
            // Running digest on the left when the bit is zero, sibling on the
            // right, and the other way round when it is one.
            // Four constraints, not two sums: with only `left + right` pinned
            // a prover hashes the tree's real pair while the running digest is a
            // leaf that was never there, and hides the difference in the sibling.
            let off = mark.path.clone() * (AB::Expr::ONE - bit.clone());
            let on = mark.path.clone() * bit.clone();
            let running = side(i);
            builder.assert_zero(off.clone() * (left.clone() - running.clone()));
            builder.assert_zero(off * (right.clone() - sib.clone()));
            builder.assert_zero(on.clone() * (left - sib));
            builder.assert_zero(on * (right - running));
        }

        // Both paths end where they are meant to.
        for i in 0..DIGEST {
            builder.assert_zero(mark.old_last.clone() * (out(&local, i) - old_root[i].clone()));
            builder.assert_zero(mark.new_last.clone() * (out(&local, i) - new_root[i].clone()));
        }

        // The index is the public one, and every bit of it is consumed.
        let idx: AB::Expr = local[IDX].into();
        builder.assert_zero(mark.path_first.clone() * (idx.clone() - index));
        builder.assert_zero(mark.new_last.clone() * (idx.clone() - bit.clone()));

        // The range check closes when a limb's bits have all arrived.
        let racc: AB::Expr = local[RACC].into();
        let accumulated = racc.clone() + rbit.clone() * mark.weight.clone();
        for (limb, end) in mark.limb_end.iter().enumerate() {
            builder.assert_zero(
                end.clone() * (accumulated.clone() - at(&local, NEW_LIMB, limb)),
            );
        }

        // --- what carries between rows ---------------------------------------
        let mut t = builder.when_transition();

        // The first block's check above covers sixteen of the leaf's twenty
        // elements. The other four are the last limbs of the owner's key
        // hash, and they sit in the leaf's last block, which the old side
        // compresses on its second-compression row and the new side on the
        // row after. They may not change either: without this a prover could
        // rewrite the tail of any account's owner, and with it lock the
        // account out of FORCE and send its exodus payout to a key nobody holds.
        let tail_gate = mark.leaf_second.clone() * (AB::Expr::ONE - new_side.clone());
        for i in 0..LEAF_ELEMS - WIDTH {
            if kind == Kind::Create {
                // Opening an account: the old tail is empty and the new one
                // is the rest of the owner the ticket named.
                t.assert_zero(tail_gate.clone() * at(&local, INPUTS + DIGEST, i));
                t.assert_zero(
                    tail_gate.clone()
                        * (at(&next, INPUTS + DIGEST, i) - extra[DIGEST + OWNER_IN_FIRST + i].clone()),
                );
            } else {
                t.assert_zero(
                    tail_gate.clone()
                        * (at(&next, INPUTS + DIGEST, i) - at(&local, INPUTS + DIGEST, i)),
                );
            }
        }

        // Each row advances its own side and leaves the other alone.
        for i in 0..DIGEST {
            let advance_new = new_side.clone();
            let advance_old = AB::Expr::ONE - new_side.clone();
            t.assert_zero(
                advance_old.clone() * (at(&next, OLD, i) - out(&local, i)),
            );
            t.assert_zero(advance_old.clone() * (at(&next, NEW, i) - at(&local, NEW, i)));
            t.assert_zero(advance_new.clone() * (at(&next, NEW, i) - out(&local, i)));
            t.assert_zero(advance_new * (at(&next, OLD, i) - at(&local, OLD, i)));
        }

        // An old path row hands its sibling and its bit to the new row beside
        // it, so the two paths cannot diverge.
        let paired = mark.path.clone() * (AB::Expr::ONE - new_side.clone());
        for i in 0..DIGEST {
            t.assert_zero(paired.clone() * (at(&next, SIB, i) - at(&local, SIB, i)));
        }
        t.assert_zero(paired.clone() * (at(&next, BIT, 0) - bit.clone()));
        t.assert_zero(paired * (at(&next, IDX, 0) - idx.clone()));

        // The index gives up a bit once the pair is done with it.
        let new_path = mark.path.clone() * new_side.clone();
        t.assert_zero(
            new_path * (idx - bit - at(&next, IDX, 0) - at(&next, IDX, 0)),
        );

        // The range accumulator takes this row's bit and empties when a limb
        // closes.
        let closing: AB::Expr = mark
            .limb_end
            .iter()
            .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
        t.assert_zero(
            at(&next, RACC, 0) - (AB::Expr::ONE - closing) * accumulated,
        );

        // The new limbs hold for the length of the update.
        for limb in 0..BALANCE_LIMBS {
            t.assert_zero(at(&next, NEW_LIMB, limb) - at(&local, NEW_LIMB, limb));
        }

        let mut first = builder.when_first_row();
        first.assert_zero(at(&local, RACC, 0));
    }
}

/// Everything the witness needs for one account's update.
pub struct Update {
    pub index: u32,
    pub old: Account,
    pub new: Account,
    pub siblings: Vec<Digest>,
    pub delta: Delta,
}

impl Update {
    /// Read an account's update out of a tree, before it is applied.
    ///
    /// The siblings are taken from the tree as it stands, which is what both
    /// paths climb through: writing the new leaf changes the nodes above it,
    /// not the siblings beside it.
    pub fn read(tree: &StateTree, index: u32, new: Account, delta: Delta) -> Self {
        Self {
            index,
            old: tree.account(index),
            new,
            siblings: tree.path(index),
            delta,
        }
    }
}

/// Build the trace for one update, and return the roots it reaches.
///
/// # Panics
///
/// If the path depth is not [`PATH_LEVELS`].
pub fn generate_trace(update: &Update) -> (RowMajorMatrix<F>, Digest, Digest) {
    assert_eq!(update.siblings.len(), PATH_LEVELS, "wrong path depth");
    let mut values = vec![F::ZERO; ROWS * WIDTH_COLS];

    let fields = [update.old.to_elements(), update.new.to_elements()];
    let new_limbs = fields[1];

    // The range bits, low limb first.
    let limb_bits = LIMB_BITS as usize;
    let mut bits = Vec::with_capacity(RANGE_BITS);
    for limb in 0..BALANCE_LIMBS {
        let value = new_limbs[limb].as_canonical_u32() as u64;
        for b in 0..limb_bits {
            bits.push((value >> b) & 1);
        }
    }

    let mut racc = F::ZERO;
    let mut side_value = [[F::ZERO; DIGEST_ELEMS]; 2];
    let mut roots = [[F::ZERO; DIGEST_ELEMS]; 2];

    for row in 0..ROWS {
        let which = row % 2;
        let cells_start = row * WIDTH_COLS;
        // The per-row scalars first; the permutation is filled below.
        {
            let cells = &mut values[cells_start..cells_start + WIDTH_COLS];
            cells[OLD..OLD + DIGEST].copy_from_slice(&side_value[0]);
            cells[NEW..NEW + DIGEST].copy_from_slice(&side_value[1]);
            cells[RACC] = racc;
            if row < RANGE_BITS {
                cells[RBIT] = F::from_u64(bits[row]);
            }
            for limb in 0..BALANCE_LIMBS {
                cells[NEW_LIMB + limb] = new_limbs[limb];
            }
        }

        let state = if row < 2 * LEAF_COMPRESSIONS {
            let f = &fields[which];
            let mut state = [F::ZERO; WIDTH];
            if row < 2 {
                state[..WIDTH].copy_from_slice(&f[..WIDTH]);
                if which == 0 {
                    // The borrow between the balance's limbs, as the
                    // constraint reads it.
                    let lhs = fields[0][0].as_canonical_u32() as u64 + to_limb(update.delta.credit, 0);
                    let rhs = fields[1][0].as_canonical_u32() as u64 + to_limb(update.delta.debit, 0);
                    let borrow = (lhs as i64 - rhs as i64) >> limb_bits;
                    values[cells_start + BORROW] = if borrow < 0 {
                        -F::from_u64((-borrow) as u64)
                    } else {
                        F::from_u64(borrow as u64)
                    };
                }
            } else {
                state[..DIGEST].copy_from_slice(&side_value[which]);
                let tail = &f[2 * DIGEST..];
                state[DIGEST..DIGEST + tail.len()].copy_from_slice(tail);
            }
            state
        } else {
            let level = (row - FIRST_PATH_ROW) / 2;
            let bit = (update.index as u64 >> level) & 1;
            let sibling = update.siblings[level];
            let running = side_value[which];
            {
                let cells = &mut values[cells_start..cells_start + WIDTH_COLS];
                cells[SIB..SIB + DIGEST].copy_from_slice(&sibling);
                cells[BIT] = F::from_u64(bit);
                cells[IDX] = F::from_u64(update.index as u64 >> level);
            }
            let (left, right) = if bit == 0 { (running, sibling) } else { (sibling, running) };
            let mut state = [F::ZERO; WIDTH];
            state[..DIGEST].copy_from_slice(&left);
            state[DIGEST..].copy_from_slice(&right);
            state
        };

        let cells = &mut values[cells_start..cells_start + WIDTH_COLS];
        let produced = perm::fill(cells, PERM, state);
        side_value[which] = produced;
        if row >= ROWS - 2 {
            roots[which] = produced;
        }

        if row < RANGE_BITS {
            racc += F::from_u64(bits[row]) * F::from_u64(1 << (row % limb_bits));
            if (row + 1) % limb_bits == 0 {
                racc = F::ZERO;
            }
        }
    }

    (RowMajorMatrix::new(values, WIDTH_COLS), roots[0], roots[1])
}

pub(crate) fn to_limb(value: u64, limb: usize) -> u64 {
    (value >> (limb as u32 * LIMB_BITS)) & ((1 << LIMB_BITS) - 1)
}

/// The public values of a live exit: the plain ones, then the counter before
/// the step.
pub fn live_exit_public_values(
    old_root: Digest,
    new_root: Digest,
    debit: u64,
    index: u32,
    old_counter: u32,
) -> Vec<F> {
    let delta = Delta { credit: 0, debit, counter_step: 1 };
    let mut out = public_values(old_root, new_root, &delta, index);
    out.push(F::from_u32(old_counter));
    out
}

/// The public values of an account opening: the plain ones, then the new
/// account's key tree root and owner.
pub fn create_public_values(
    old_root: Digest,
    new_root: Digest,
    credit: u64,
    index: u32,
    auth_root: &Digest,
    owner: &[u8; 32],
) -> Vec<F> {
    let delta = Delta { credit, debit: 0, counter_step: 0 };
    let mut out = public_values(old_root, new_root, &delta, index);
    out.extend_from_slice(auth_root);
    out.extend_from_slice(&pkh_to_limbs(owner));
    out
}

/// The public values an update proof carries, in the order the AIR reads them.
pub fn public_values(
    old_root: Digest,
    new_root: Digest,
    delta: &Delta,
    index: u32,
) -> Vec<F> {
    let mut out = old_root.to_vec();
    out.extend_from_slice(&new_root);
    for limb in 0..BALANCE_LIMBS {
        out.push(F::from_u64(to_limb(delta.credit, limb)));
    }
    for limb in 0..BALANCE_LIMBS {
        out.push(F::from_u64(to_limb(delta.debit, limb)));
    }
    out.push(F::from_u32(delta.counter_step));
    out.push(F::from_u32(index));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_update_is_sixty_four_rows() {
        assert_eq!(ROWS, 64);
        assert!(ROWS.is_power_of_two());
        assert_eq!(RANGE_BITS, 60);
        assert!(RANGE_BITS <= ROWS, "the range bits have to fit in the rows");
    }
}
