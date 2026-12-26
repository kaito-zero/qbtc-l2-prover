//! Many account updates of one kind in one proof.
//!
//! [`update`](crate::update) proves one account's move and publishes what L1
//! has to match: the index, the amount, and for some kinds the old counter or
//! the new account's identity. A batch with a hundred deposits would carry a
//! hundred of those proofs. This circuit proves them together: a slot an
//! update, a running root through the slots, and in place of public values
//! that grow with the batch, one digest over the list of records. L1 has the
//! list in the envelope, folds it the same way ([`records_digest`]) and
//! compares.
//!
//! ## Shape
//!
//! A slot is the single update's sixty-four rows with the fold in the middle:
//!
//! ```text
//!   0  old leaf, first compression      1  new leaf, first compression
//!   2  old leaf, second compression     3  new leaf, second compression
//!   4  fold: index, amount, old counter
//!   5  fold: the new leaf's digest      (openings only)
//!   .  old path, level 0                .  new path, level 0
//!  ...
//! ```
//!
//! The fold sits there because everything it commits to is at hand. The index
//! column is about to be consumed by the path, and the new leaf's digest is
//! the running value of the new side. For an opening that digest is the
//! cheapest way to name the key tree root and the owner: seventeen elements
//! that would otherwise need columns to reach a record row.
//!
//! ## Empty slots
//!
//! As in the transfer and exit circuits, the markers are preprocessed and
//! cover every slot the height holds, so L1 keeps one key per kind and height.
//! An empty slot runs an honest update on a tree of its own, and `LIVE` keeps
//! it from the root and the digest.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::limbs::LIMB_BITS;
use qbtc_l2_state::state::{Account, LEAF_ELEMS, StateTree};

use crate::perm::{self, DIGEST, WIDTH};
use crate::update::{BALANCE_LIMBS, COUNTER, Delta, PATH_LEVELS, RANGE_BITS, Update, to_limb};

/// What every update in the proof does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A credit into an account; nothing else about it changes.
    Deposit,
    /// A deposit that opens an account on an empty leaf.
    Opening,
    /// The whole balance leaves and the counter steps by one.
    LiveExit,
}

impl Kind {
    /// Compressions that fold one record into the digest.
    pub const fn folds(self) -> usize {
        match self {
            Kind::Opening => 2,
            Kind::Deposit | Kind::LiveExit => 1,
        }
    }

    /// Rows one update takes.
    pub const fn slot_rows(self) -> usize {
        self.path_base() + 2 * PATH_LEVELS
    }

    /// The first path row within a slot.
    pub const fn path_base(self) -> usize {
        FOLD_ROW + self.folds()
    }
}

/// The first fold row within a slot.
pub const FOLD_ROW: usize = 4;

/// The two sides' running digests, as in the single update.
pub const OLD: usize = 0;
pub const NEW: usize = OLD + DIGEST;
/// The sibling, shared by a pair of path rows.
pub const SIB: usize = NEW + DIGEST;
pub const BIT: usize = SIB + DIGEST;
/// The part of the index not yet consumed.
pub const IDX: usize = BIT + 1;
/// The range check on the new balance.
pub const RBIT: usize = IDX + 1;
pub const RACC: usize = RBIT + 1;
pub const NEW_LIMB: usize = RACC + 1;
pub const BORROW: usize = NEW_LIMB + BALANCE_LIMBS;
/// What the record says, carried from the leaf rows to the fold.
pub const AMOUNT: usize = BORROW + 1;
pub const OLD_COUNTER: usize = AMOUNT + BALANCE_LIMBS;
/// The state root this slot starts from.
pub const ROOT: usize = OLD_COUNTER + 1;
/// The digest over the records folded so far.
pub const ACC: usize = ROOT + DIGEST;
/// Whether the slot holds a real update.
pub const LIVE: usize = ACC + DIGEST;
pub const PERM: usize = LIVE + 1;
pub const INPUTS: usize = PERM;
pub const WIDTH_COLS: usize = PERM + perm::COLUMNS;

const fn output() -> usize {
    perm::output(PERM)
}

/// Preprocessed columns, in the order [`Marks::read`] expects.
pub const PREPROCESSED_COLS: usize = 13 + BALANCE_LIMBS;

/// Old root, new root, digest over the records.
pub const PUBLIC: usize = 3 * DIGEST;

/// The multi-slot update circuit. The kind and the height fix it, and with it
/// the verifying key.
#[derive(Clone, Copy, Debug)]
pub struct MultiAir {
    kind: Kind,
    height: usize,
}

impl MultiAir {
    /// The AIR at the smallest height that holds `updates` updates.
    ///
    /// # Panics
    ///
    /// If `updates` is zero.
    pub fn new(kind: Kind, updates: usize) -> Self {
        assert!(updates > 0, "no updates to prove");
        Self::with_height(kind, (updates * kind.slot_rows()).next_power_of_two())
    }

    /// The AIR for a trace of `height` rows, which is all a verifier needs.
    ///
    /// # Panics
    ///
    /// If `height` is not a power of two or holds no update.
    pub fn with_height(kind: Kind, height: usize) -> Self {
        assert!(height.is_power_of_two(), "the height is not a power of two");
        assert!(height >= kind.slot_rows(), "the height holds no update");
        Self { kind, height }
    }

    pub const fn height(&self) -> usize {
        self.height
    }

    /// Updates the height has room for. No slot length is a power of two, so
    /// at least one padding row always follows the last slot, which is where
    /// its root and digest land.
    pub const fn slots(&self) -> usize {
        self.height / self.kind.slot_rows()
    }
}

/// Which kind of row this is. All zero on padding.
struct Marks<E> {
    old_first: E,
    new_first: E,
    old_second: E,
    new_second: E,
    fold: E,
    fold_leaf: E,
    path_old: E,
    path_new: E,
    old_last: E,
    /// The last row of a slot.
    new_last: E,
    /// Every row of a slot but its last.
    inside: E,
    /// The two leaf rows whose next row is still a leaf row or the fold, on
    /// which the record's fields are carried.
    leaf: E,
    weight: E,
    limb_end: Vec<E>,
}

impl<E: Clone> Marks<E> {
    fn read(v: &[E]) -> Self {
        let at = |i: usize| v[i].clone();
        Self {
            old_first: at(0),
            new_first: at(1),
            old_second: at(2),
            new_second: at(3),
            fold: at(4),
            fold_leaf: at(5),
            path_old: at(6),
            path_new: at(7),
            old_last: at(8),
            new_last: at(9),
            inside: at(10),
            leaf: at(11),
            weight: at(12),
            limb_end: v[13..13 + BALANCE_LIMBS].to_vec(),
        }
    }
}

impl BaseAir<F> for MultiAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (OLD..=IDX)
            .chain([RACC])
            .chain(NEW_LIMB..NEW_LIMB + BALANCE_LIMBS)
            .chain(AMOUNT..=LIVE)
            .chain(INPUTS..INPUTS + WIDTH)
            .collect()
    }

    fn preprocessed_width(&self) -> usize {
        PREPROCESSED_COLS
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let slot = self.kind.slot_rows();
        let base = self.kind.path_base();
        let limb_bits = LIMB_BITS as usize;
        let mut values = vec![F::ZERO; self.height * PREPROCESSED_COLS];
        for row in 0..self.slots() * slot {
            let w = row % slot;
            let cells = &mut values[row * PREPROCESSED_COLS..(row + 1) * PREPROCESSED_COLS];
            let new_side = w >= base && (w - base) % 2 == 1;
            let marks = [
                w == 0,
                w == 1,
                w == 2,
                w == 3,
                w == FOLD_ROW,
                w > FOLD_ROW && w < base,
                w >= base && !new_side,
                new_side,
                w == slot - 2,
                w == slot - 1,
                w < slot - 1,
                w < FOLD_ROW,
            ];
            for (cell, on) in cells.iter_mut().zip(marks) {
                *cell = F::from_bool(on);
            }
            if w < RANGE_BITS {
                cells[12] = F::from_u64(1 << (w % limb_bits));
            }
            for limb in 0..BALANCE_LIMBS {
                cells[13 + limb] = F::from_bool(w == (limb + 1) * limb_bits - 1);
            }
        }
        Some(RowMajorMatrix::new(values, PREPROCESSED_COLS))
    }

    fn num_public_values(&self) -> usize {
        PUBLIC
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MultiAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        let pre = builder.preprocessed().current_slice().to_vec();
        let mark =
            Marks::<AB::Expr>::read(&pre.iter().map(|&v| v.into()).collect::<Vec<_>>());
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let kind = self.kind;

        let here = |col: usize| -> AB::Expr { local[col].into() };
        let then = |col: usize| -> AB::Expr { next[col].into() };
        let out = |i: usize| -> AB::Expr { local[output() + i].into() };
        let one = AB::Expr::ONE;

        perm::eval(builder, &local, PERM);

        let bit = here(BIT);
        let rbit = here(RBIT);
        let live = here(LIVE);
        builder.assert_bool(bit.clone());
        builder.assert_bool(rbit.clone());
        builder.assert_bool(live.clone());

        // --- the leaf hashes ---------------------------------------------------
        let second = mark.old_second.clone() + mark.new_second.clone();
        for i in 0..DIGEST {
            builder.assert_zero(mark.old_second.clone() * (here(INPUTS + i) - here(OLD + i)));
            builder.assert_zero(mark.new_second.clone() * (here(INPUTS + i) - here(NEW + i)));
        }
        for i in LEAF_ELEMS - 2 * DIGEST..DIGEST {
            builder.assert_zero(second.clone() * here(INPUTS + DIGEST + i));
        }

        // --- what the update may change ----------------------------------------
        //
        // On the old leaf's first row, whose next row is the new leaf's.
        {
            let gate = mark.old_first.clone();
            let amount = |limb: usize| here(AMOUNT + limb);
            match kind {
                Kind::Deposit => {
                    for i in COUNTER..WIDTH {
                        builder.assert_zero(gate.clone() * (then(INPUTS + i) - here(INPUTS + i)));
                    }
                }
                Kind::Opening => {
                    // Every element of the old leaf is zero, so an account
                    // that is merely out of money cannot be taken over. The
                    // key tree root and owner of the new one are whatever the
                    // digest fold commits to.
                    for i in 0..WIDTH {
                        builder.assert_zero(gate.clone() * here(INPUTS + i));
                    }
                    builder.assert_zero(gate.clone() * then(INPUTS + COUNTER));
                }
                Kind::LiveExit => {
                    for i in COUNTER + 1..WIDTH {
                        builder.assert_zero(gate.clone() * (then(INPUTS + i) - here(INPUTS + i)));
                    }
                    for limb in 0..BALANCE_LIMBS {
                        builder.assert_zero(gate.clone() * then(INPUTS + limb));
                        builder.assert_zero(gate.clone() * (here(INPUTS + limb) - amount(limb)));
                    }
                    builder.assert_zero(gate.clone() * (here(INPUTS + COUNTER) - here(OLD_COUNTER)));
                    builder.assert_zero(
                        gate.clone()
                            * (then(INPUTS + COUNTER) - here(INPUTS + COUNTER) - one.clone()),
                    );
                }
            }
            if kind != Kind::LiveExit {
                // old + amount = new, limb by limb. The record holds the
                // amount to two limbs under 2^30, and the range check below
                // holds the new balance to the same.
                let scale = AB::Expr::from_u64(1 << LIMB_BITS);
                let carry = here(BORROW);
                builder.assert_zero(gate.clone() * carry.clone() * (carry.clone() - one.clone()));
                builder.assert_zero(
                    gate.clone()
                        * (here(INPUTS) + amount(0) - then(INPUTS) - carry.clone() * scale),
                );
                builder.assert_zero(
                    gate.clone() * (here(INPUTS + 1) + amount(1) + carry - then(INPUTS + 1)),
                );
            }
            for limb in 0..BALANCE_LIMBS {
                builder.assert_zero(gate.clone() * (here(NEW_LIMB + limb) - then(INPUTS + limb)));
            }
            builder.assert_zero(gate * here(RACC));
        }

        // --- the fold ----------------------------------------------------------
        for i in 0..DIGEST {
            builder.assert_zero(
                (mark.fold.clone() + mark.fold_leaf.clone()) * (here(INPUTS + i) - here(ACC + i)),
            );
            builder.assert_zero(
                mark.fold_leaf.clone() * (here(INPUTS + DIGEST + i) - here(NEW + i)),
            );
        }
        {
            let gate = mark.fold.clone();
            let rec = INPUTS + DIGEST;
            builder.assert_zero(gate.clone() * (here(rec) - here(IDX)));
            for limb in 0..BALANCE_LIMBS {
                builder.assert_zero(gate.clone() * (here(rec + 1 + limb) - here(AMOUNT + limb)));
            }
            let counter =
                if kind == Kind::LiveExit { here(OLD_COUNTER) } else { AB::Expr::ZERO };
            builder.assert_zero(gate.clone() * (here(rec + 3) - counter));
            for i in 4..DIGEST {
                builder.assert_zero(gate.clone() * here(rec + i));
            }
        }

        // --- the two paths -----------------------------------------------------
        let path = mark.path_old.clone() + mark.path_new.clone();
        for i in 0..DIGEST {
            let left = here(INPUTS + i);
            let right = here(INPUTS + DIGEST + i);
            let sib = here(SIB + i);
            let running =
                mark.path_old.clone() * here(OLD + i) + mark.path_new.clone() * here(NEW + i);
            let off = one.clone() - bit.clone();
            // Each input on its own: see the same place in `update`.
            builder.assert_zero(off.clone() * (path.clone() * left.clone() - running.clone()));
            builder.assert_zero(path.clone() * off * (right.clone() - sib.clone()));
            builder.assert_zero(path.clone() * bit.clone() * (left - sib));
            builder.assert_zero(bit.clone() * (path.clone() * right - running));
        }
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.old_last.clone() * live.clone() * (out(i) - here(ROOT + i)),
            );
        }
        // Thirty bits consume the whole index.
        builder.assert_zero(mark.new_last.clone() * (here(IDX) - bit.clone()));

        let accumulated = here(RACC) + rbit * mark.weight.clone();
        for (limb, end) in mark.limb_end.iter().enumerate() {
            builder.assert_zero(end.clone() * (accumulated.clone() - here(NEW_LIMB + limb)));
        }

        // --- what carries between rows -----------------------------------------
        let mut t = builder.when_transition();

        // The leaf's last four elements, the tail of the owner.
        for i in 0..LEAF_ELEMS - WIDTH {
            let (old, new) = (here(INPUTS + DIGEST + i), then(INPUTS + DIGEST + i));
            let gate = mark.old_second.clone();
            t.assert_zero(gate * if kind == Kind::Opening { old } else { new - old });
        }

        let adv_old =
            mark.old_first.clone() + mark.old_second.clone() + mark.path_old.clone();
        let adv_new = mark.new_first.clone() + mark.new_second.clone() + mark.path_new.clone()
            - mark.new_last.clone();
        for i in 0..DIGEST {
            // A side takes this row's output if the row was its own and holds
            // otherwise.
            t.assert_zero(
                mark.inside.clone() * (then(OLD + i) - here(OLD + i))
                    - adv_old.clone() * (out(i) - here(OLD + i)),
            );
            t.assert_zero(
                mark.inside.clone() * (then(NEW + i) - here(NEW + i))
                    - adv_new.clone() * (out(i) - here(NEW + i)),
            );
            t.assert_zero(mark.path_old.clone() * (then(SIB + i) - here(SIB + i)));
        }
        t.assert_zero(mark.path_old.clone() * (then(BIT) - bit.clone()));
        t.assert_zero(
            (mark.path_old.clone() + mark.fold.clone() + mark.fold_leaf.clone())
                * (then(IDX) - here(IDX)),
        );
        t.assert_zero(
            (mark.path_new.clone() - mark.new_last.clone())
                * (here(IDX) - bit - then(IDX).double()),
        );

        let closing =
            mark.limb_end.iter().fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
        t.assert_zero(
            mark.inside.clone() * (then(RACC) - (one.clone() - closing) * accumulated),
        );
        for limb in 0..BALANCE_LIMBS {
            t.assert_zero(
                mark.inside.clone() * (then(NEW_LIMB + limb) - here(NEW_LIMB + limb)),
            );
        }
        for col in AMOUNT..=OLD_COUNTER {
            t.assert_zero(mark.leaf.clone() * (then(col) - here(col)));
        }

        // The root and the digest stand still except where a live slot moves
        // them.
        let folding = (mark.fold.clone() + mark.fold_leaf.clone()) * live.clone();
        let landing = mark.new_last.clone() * live.clone();
        for i in 0..DIGEST {
            t.assert_zero(
                then(ACC + i) - here(ACC + i) - folding.clone() * (out(i) - here(ACC + i)),
            );
            t.assert_zero(
                then(ROOT + i) - here(ROOT + i) - landing.clone() * (out(i) - here(ROOT + i)),
            );
        }

        // A slot is live or not as a whole, and the live ones come first.
        t.assert_zero(mark.inside.clone() * (then(LIVE) - live.clone()));
        t.assert_zero(mark.new_last.clone() * then(LIVE) * (one - live));

        let mut first = builder.when_first_row();
        for i in 0..DIGEST {
            first.assert_zero(here(ROOT + i) - public[i].clone());
            first.assert_zero(here(ACC + i));
        }
        first.assert_one(here(LIVE));
        let mut last = builder.when_last_row();
        for i in 0..DIGEST {
            last.assert_zero(here(ROOT + i) - public[DIGEST + i].clone());
            last.assert_zero(here(ACC + i) - public[2 * DIGEST + i].clone());
        }
    }
}

/// One entry of the list L1 reads from the envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub index: u32,
    pub amount: u64,
    /// The counter before a live exit; zero for the other kinds.
    pub old_counter: u32,
    /// The account an opening writes, less its balance, which is the amount.
    pub opened: Option<(Digest, [u8; 32])>,
}

/// The digest L1 computes from the list. The caller has checked that indices
/// are under 2^30, counters under the field's order and amounts under 2^60, or
/// two lists could share a digest.
pub fn records_digest(h: &Hasher, records: &[Record]) -> Digest {
    let mut acc = [F::ZERO; DIGEST_ELEMS];
    for r in records {
        let mut chunk = [F::ZERO; DIGEST_ELEMS];
        chunk[0] = F::from_u32(r.index);
        for limb in 0..BALANCE_LIMBS {
            chunk[1 + limb] = F::from_u64(to_limb(r.amount, limb));
        }
        chunk[3] = F::from_u32(r.old_counter);
        acc = h.compress(acc, chunk);
        if let Some((auth_root, owner)) = &r.opened {
            let account = Account {
                balance: r.amount,
                leaf_counter: 0,
                l2_auth_root: *auth_root,
                l1_owner_pkh: *owner,
            };
            acc = h.compress(acc, account.hash(h));
        }
    }
    acc
}

/// The update that fills an empty slot, on a tree of its own.
fn dummy(kind: Kind) -> &'static Update {
    use std::sync::OnceLock;
    static HOLD: OnceLock<Update> = OnceLock::new();
    static EXIT: OnceLock<Update> = OnceLock::new();
    let build = |step: u32| {
        let tree = StateTree::new(&Hasher::new(), PATH_LEVELS as u32);
        let mut new = Account::empty();
        new.leaf_counter = step;
        Update::read(&tree, 0, new, Delta { credit: 0, debit: 0, counter_step: step })
    };
    match kind {
        Kind::Deposit | Kind::Opening => HOLD.get_or_init(|| build(0)),
        Kind::LiveExit => EXIT.get_or_init(|| build(1)),
    }
}

/// Build the trace. The updates have to have been read one after another from
/// the tree each leaves behind. Returns the root and the digest it ends on.
///
/// # Panics
///
/// If there are no updates, they do not fit, or a path has the wrong depth.
pub fn generate_trace(
    air: &MultiAir,
    old_root: Digest,
    updates: &[Update],
) -> (RowMajorMatrix<F>, Digest, Digest) {
    generate_trace_with(air, old_root, updates, |_| {})
}

/// [`generate_trace`] with the leaves' elements altered before they are
/// hashed. Only for tests: an `Account` cannot hold a limb of thirty-one bits,
/// and a forger's leaf can.
#[doc(hidden)]
pub fn generate_trace_with(
    air: &MultiAir,
    old_root: Digest,
    updates: &[Update],
    bend: impl Fn(&mut [[F; LEAF_ELEMS]; 2]),
) -> (RowMajorMatrix<F>, Digest, Digest) {
    let kind = air.kind;
    assert!(!updates.is_empty(), "no updates to prove");
    assert!(
        updates.len() <= air.slots(),
        "{} updates do not fit in {} rows",
        updates.len(),
        air.height
    );
    let (slot, base) = (kind.slot_rows(), kind.path_base());
    let limb_bits = LIMB_BITS as usize;
    let mut values = vec![F::ZERO; air.height * WIDTH_COLS];
    let (mut root, mut acc) = (old_root, [F::ZERO; DIGEST_ELEMS]);

    for n in 0..air.slots() {
        let live = n < updates.len();
        let u = if live { &updates[n] } else { dummy(kind) };
        assert_eq!(u.siblings.len(), PATH_LEVELS, "wrong path depth");
        let mut fields = [u.old.to_elements(), u.new.to_elements()];
        if live {
            bend(&mut fields);
        }
        let amount = if kind == Kind::LiveExit { u.delta.debit } else { u.delta.credit };
        let mut side = [[F::ZERO; DIGEST_ELEMS]; 2];
        let mut racc = F::ZERO;

        for w in 0..slot {
            let start = (n * slot + w) * WIDTH_COLS;
            let cells = &mut values[start..start + WIDTH_COLS];
            cells[OLD..OLD + DIGEST].copy_from_slice(&side[0]);
            cells[NEW..NEW + DIGEST].copy_from_slice(&side[1]);
            cells[ROOT..ROOT + DIGEST].copy_from_slice(&root);
            cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
            cells[LIVE] = F::from_bool(live);
            cells[RACC] = racc;
            for limb in 0..BALANCE_LIMBS {
                cells[NEW_LIMB + limb] = fields[1][limb];
                cells[AMOUNT + limb] = F::from_u64(to_limb(amount, limb));
            }
            cells[OLD_COUNTER] = fields[0][COUNTER];
            if w < RANGE_BITS {
                let limb = fields[1][w / limb_bits].as_canonical_u32();
                let b = F::from_u32((limb >> (w % limb_bits)) & 1);
                cells[RBIT] = b;
                racc += b * F::from_u64(1 << (w % limb_bits));
                if (w + 1) % limb_bits == 0 {
                    racc = F::ZERO;
                }
            }

            let mut state = [F::ZERO; WIDTH];
            // Which side the row belongs to, if either.
            let mut owner = None;
            match w {
                0 | 1 => {
                    state.copy_from_slice(&fields[w][..WIDTH]);
                    if w == 0 && kind != Kind::LiveExit {
                        let sum = u64::from(fields[0][0].as_canonical_u32()) + to_limb(amount, 0);
                        cells[BORROW] = F::from_u64(sum >> LIMB_BITS);
                    }
                    owner = Some(w);
                }
                2 | 3 => {
                    state[..DIGEST].copy_from_slice(&side[w - 2]);
                    state[DIGEST..DIGEST + LEAF_ELEMS - WIDTH]
                        .copy_from_slice(&fields[w - 2][WIDTH..]);
                    owner = Some(w - 2);
                }
                _ if w < base => {
                    cells[IDX] = F::from_u32(u.index);
                    state[..DIGEST].copy_from_slice(&acc);
                    if w == FOLD_ROW {
                        state[DIGEST] = F::from_u32(u.index);
                        for limb in 0..BALANCE_LIMBS {
                            state[DIGEST + 1 + limb] = F::from_u64(to_limb(amount, limb));
                        }
                        if kind == Kind::LiveExit {
                            state[DIGEST + 3] = fields[0][COUNTER];
                        }
                    } else {
                        state[DIGEST..].copy_from_slice(&side[1]);
                    }
                }
                _ => {
                    let (level, which) = ((w - base) / 2, (w - base) % 2);
                    let bit = (u.index >> level) & 1;
                    let sibling = u.siblings[level];
                    cells[SIB..SIB + DIGEST].copy_from_slice(&sibling);
                    cells[BIT] = F::from_u32(bit);
                    cells[IDX] = F::from_u32(u.index >> level);
                    let (l, r) =
                        if bit == 0 { (side[which], sibling) } else { (sibling, side[which]) };
                    state[..DIGEST].copy_from_slice(&l);
                    state[DIGEST..].copy_from_slice(&r);
                    owner = Some(which);
                }
            }
            let produced = perm::fill(cells, PERM, state);
            match owner {
                Some(which) => side[which] = produced,
                None if live => acc = produced,
                None => {}
            }
        }
        if live {
            root = side[1];
        }
    }

    for row in air.slots() * slot..air.height {
        let cells = &mut values[row * WIDTH_COLS..(row + 1) * WIDTH_COLS];
        cells[ROOT..ROOT + DIGEST].copy_from_slice(&root);
        cells[ACC..ACC + DIGEST].copy_from_slice(&acc);
        let _ = perm::fill(cells, PERM, [F::ZERO; WIDTH]);
    }
    (RowMajorMatrix::new(values, WIDTH_COLS), root, acc)
}

/// The public values: old root, new root, records digest.
pub fn public_values(old_root: Digest, new_root: Digest, digest: Digest) -> Vec<F> {
    [old_root, new_root, digest].concat()
}
