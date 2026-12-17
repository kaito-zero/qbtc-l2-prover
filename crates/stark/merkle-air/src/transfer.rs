//! The transfer circuit.
//!
//! One transfer is 661 rows, which is what section 12 of the design notes
//! counted and what the row budget below spends:
//!
//! ```text
//!     0        the transaction digest
//!     1..64    the sender's account update
//!    65..128   the recipient's
//!   129..148   the sender's WOTS+ key tree path
//!   149..660   the signature
//! ```
//!
//! ## What is proved so far
//!
//! The state transition: the two accounts move from the public old root to the
//! public new root, the sender's balance falls by the amount plus the fee, the
//! recipient's rises by the amount, the sender's counter steps by one and
//! equals the nonce the transaction claims, and the transaction digest is the
//! hash of the fields all of that used.
//!
//! The last two regions are laid out and run honest permutations, but their
//! constraints are not written yet, so **the circuit does not yet prove the
//! transfer was authorised**. Until it does, a prover who knows the state can
//! move anyone's balance. The layout is final so that adding them is an append
//! rather than a rewrite.
//!
//! ## Where the roots go
//!
//! Two updates, three roots. The sender's old root is the public one, the
//! sender's new root is the recipient's old root, and the recipient's new root
//! is the public new root. The middle one is carried in columns of its own
//! rather than exposed: it is an artefact of doing the updates one after the
//! other, and nothing outside the circuit should depend on the order.
//!
//! ## Range checks
//!
//! Three values are computed rather than published, so the circuit has to bound
//! them itself: the amount plus the fee, and each account's new balance. The
//! transfer's own fields are published as data, so L1 bounds those; the circuit
//! only has to bind them to the digest.
//!
//! The bits go one a row into rows the hashing needs anyway, as in the exit and
//! update circuits, and 661 rows is far more room than the 153 bits need.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use qbtc_l2_state::hash::{DIGEST_ELEMS, Digest, Hasher};
use qbtc_l2_state::limbs::LIMB_BITS;
use qbtc_l2_state::state::{Account, LEAF_ELEMS, StateTree, Transfer};

use crate::perm::{self, DIGEST, WIDTH};

/// Levels in the state tree.
pub const PATH_LEVELS: usize = 30;

/// Rows one account update occupies: two leaf compressions and thirty path
/// levels, each done twice, old and new interleaved.
pub const UPDATE_ROWS: usize = 2 * (2 + PATH_LEVELS);

/// Levels in an account's WOTS+ key tree.
pub const KEY_PATH_LEVELS: usize = 20;

/// Rows one signature occupies: 128 chains of three steps and a fold.
pub const SIGNATURE_ROWS: usize = 512;

/// Where each region starts within a transfer.
pub const DIGEST_ROW: usize = 0;
pub const SENDER_BASE: usize = 1;
pub const RECIPIENT_BASE: usize = SENDER_BASE + UPDATE_ROWS;
pub const KEY_PATH_BASE: usize = RECIPIENT_BASE + UPDATE_ROWS;
pub const SIGNATURE_BASE: usize = KEY_PATH_BASE + KEY_PATH_LEVELS;

/// Rows one transfer occupies.
pub const ROWS_PER_TRANSFER: usize = SIGNATURE_BASE + SIGNATURE_ROWS;

/// Limbs a balance or an amount takes.
pub const LIMBS: usize = 2;

/// Where the fields sit in a leaf preimage.
const BALANCE: usize = 0;
const COUNTER: usize = LIMBS;

// --- columns carried the length of a transfer -------------------------------

/// The transaction digest, produced on row 0 and read by the signature.
pub const TXD: usize = 0;

/// The transfer's own fields, in the order the digest hashes them.
pub const SENDER_ID: usize = TXD + DIGEST;
pub const RECIPIENT_ID: usize = SENDER_ID + 1;
pub const AMOUNT: usize = RECIPIENT_ID + 1;
pub const FEE: usize = AMOUNT + LIMBS;
pub const NONCE: usize = FEE + LIMBS;

/// The amount plus the fee, which is what leaves the sender.
pub const TOTAL: usize = NONCE + 1;

/// The root between the two updates.
pub const MID_ROOT: usize = TOTAL + LIMBS;

/// The new balances, carried so the range check has something to compare
/// against when its bits run out.
pub const SENDER_NEW: usize = MID_ROOT + DIGEST;
pub const RECIPIENT_NEW: usize = SENDER_NEW + LIMBS;

/// One bit of a range-checked value, and those bits accumulated.
pub const RBIT: usize = RECIPIENT_NEW + LIMBS;
pub const RACC: usize = RBIT + 1;

/// The state root this transfer starts from.
///
/// Carried across the whole batch rather than within a transfer: each transfer
/// begins where the one before it left off, so the public roots bind only the
/// two ends. A column rather than a public value per transfer, since a
/// constraint cannot index public values by row.
pub const ROOT: usize = RACC + 1;

// --- columns a region uses while it is running ------------------------------

/// The old side's running value: a leaf-hash intermediate, then the digest
/// climbing the old path. Also the key tree path's running digest.
pub const OLD: usize = ROOT + DIGEST;

/// The same for the new side.
pub const NEW: usize = OLD + DIGEST;

/// The sibling at this level, shared by an update's two paths.
pub const SIB: usize = NEW + DIGEST;

/// Which side the running digest sits on, and the index still to be consumed.
pub const BIT: usize = SIB + DIGEST;
pub const IDX: usize = BIT + 1;

/// Borrows: one for the amount plus the fee, one for each account's balance.
pub const CARRY: usize = IDX + 1;
pub const SENDER_BORROW: usize = CARRY + 1;
pub const RECIPIENT_BORROW: usize = SENDER_BORROW + 1;

/// Where the permutation's own columns start.
pub const PERM: usize = RECIPIENT_BORROW + 1;

/// The permutation's inputs.
pub const INPUTS: usize = PERM;

/// Total columns.
pub const WIDTH_COLS: usize = PERM + perm::COLUMNS;

/// The digest this row's permutation produced.
pub const fn output() -> usize {
    perm::output(PERM)
}

/// Values the circuit computes and so has to bound itself, in the order their
/// bits arrive.
///
/// The transfer's own fields are published as data, so L1 bounds those; these
/// three are derived inside the circuit and nothing outside sees them.
const RANGED: [(usize, usize); 3] = [
    (TOTAL, LIMB_BITS as usize),
    (SENDER_NEW, LIMB_BITS as usize),
    (RECIPIENT_NEW, LIMB_BITS as usize),
];

/// Bits the range check covers: the low limb of each derived value.
pub const RANGE_BITS: usize = RANGED.len() * LIMB_BITS as usize;

/// Preprocessed columns, in the order [`Marks::read`] expects.
pub const PREPROCESSED_COLS: usize = 16 + RANGED.len();

/// Proves a batch of transfers.
#[derive(Clone, Copy, Debug)]
pub struct TransferAir {
    transfers: usize,
}

impl TransferAir {
    /// # Panics
    ///
    /// If `transfers` is zero.
    pub fn new(transfers: usize) -> Self {
        assert!(transfers > 0, "no transfers to prove");
        Self { transfers }
    }

    pub const fn transfers(&self) -> usize {
        self.transfers
    }

    pub fn height(&self) -> usize {
        (self.transfers * ROWS_PER_TRANSFER).next_power_of_two()
    }

    /// The largest batch that fills a trace of `height` rows.
    pub const fn batch_filling(height: usize) -> usize {
        height / ROWS_PER_TRANSFER
    }
}

/// Which kind of row this is.
struct Marks<E> {
    /// The transaction digest row.
    digest: E,
    /// A leaf hash's first compression, in either update.
    leaf_first: E,
    /// Its second.
    leaf_second: E,
    /// An update's path row.
    path: E,
    /// The new side of an update rather than the old.
    new_side: E,
    /// The first path row of an update, where the index is checked.
    path_first: E,
    /// The last old row and the last new row of the sender's update.
    sender_old_last: E,
    sender_new_last: E,
    /// The same for the recipient's.
    recipient_old_last: E,
    recipient_new_last: E,
    /// The sender's leaf-first row, where its arithmetic is stated, and the
    /// recipient's.
    sender_arith: E,
    recipient_arith: E,
    /// The weight this row's range bit carries, zero where there is none.
    weight: E,
    /// Every row of the sender's update, to tell the two apart.
    sender_region: E,
    /// The last row of a transfer, where everything carried is let go.
    transfer_last: E,
    /// The row where each range-checked value's bits have all arrived.
    limb_end: Vec<E>,
    /// The last transfer's last row, where the batch reaches the public new
    /// root.
    final_root: E,
}

impl<E: Clone> Marks<E> {
    fn read(values: &[E]) -> Self {
        Self {
            digest: values[0].clone(),
            leaf_first: values[1].clone(),
            leaf_second: values[2].clone(),
            path: values[3].clone(),
            new_side: values[4].clone(),
            path_first: values[5].clone(),
            sender_old_last: values[6].clone(),
            sender_new_last: values[7].clone(),
            recipient_old_last: values[8].clone(),
            recipient_new_last: values[9].clone(),
            sender_arith: values[10].clone(),
            recipient_arith: values[11].clone(),
            weight: values[12].clone(),
            sender_region: values[13].clone(),
            transfer_last: values[14].clone(),
            limb_end: values[15..15 + RANGED.len()].to_vec(),
            final_root: values[15 + RANGED.len()].clone(),
        }
    }
}

/// Where a row sits inside a transfer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Region {
    Digest,
    /// An update, with the row's offset inside it and whether it is the
    /// sender's.
    Update { sender: bool, offset: usize },
    KeyPath { level: usize },
    Signature { offset: usize },
    /// Past the last transfer.
    Padding,
}

/// Classify a row of the trace.
pub fn region(row: usize, transfers: usize) -> Region {
    if row >= transfers * ROWS_PER_TRANSFER {
        return Region::Padding;
    }
    let within = row % ROWS_PER_TRANSFER;
    if within == DIGEST_ROW {
        Region::Digest
    } else if within < RECIPIENT_BASE {
        Region::Update { sender: true, offset: within - SENDER_BASE }
    } else if within < KEY_PATH_BASE {
        Region::Update { sender: false, offset: within - RECIPIENT_BASE }
    } else if within < SIGNATURE_BASE {
        Region::KeyPath { level: within - KEY_PATH_BASE }
    } else {
        Region::Signature { offset: within - SIGNATURE_BASE }
    }
}

/// The last path row of an update, old side and new side.
const OLD_LAST: usize = UPDATE_ROWS - 2;
const NEW_LAST: usize = UPDATE_ROWS - 1;
const FIRST_PATH: usize = 4;

impl BaseAir<F> for TransferAir {
    fn width(&self) -> usize {
        WIDTH_COLS
    }

    fn main_next_row_columns(&self) -> Vec<usize> {
        (TXD..=RACC)
            .chain(ROOT..ROOT + DIGEST)
            .chain(OLD..OLD + 2 * DIGEST)
            .chain(SIB..SIB + DIGEST)
            .chain([BIT, IDX])
            .chain(INPUTS..INPUTS + WIDTH)
            .collect()
    }

    fn preprocessed_width(&self) -> usize {
        PREPROCESSED_COLS
    }

    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        let height = self.height();
        let mut values = vec![F::ZERO; height * PREPROCESSED_COLS];
        // Where each range-checked value's bits sit: one a row, from the first
        // row of the sender's update onward.
        let weight_of = |row: usize| -> F {
            let within = row % ROWS_PER_TRANSFER;
            if (SENDER_BASE..SENDER_BASE + RANGE_BITS).contains(&within) {
                let n = within - SENDER_BASE;
                F::from_u64(1 << (n % LIMB_BITS as usize))
            } else {
                F::ZERO
            }
        };
        let transfer_of = |row: usize| row / ROWS_PER_TRANSFER;
        for row in 0..self.transfers * ROWS_PER_TRANSFER {
            let cells = &mut values[row * PREPROCESSED_COLS..(row + 1) * PREPROCESSED_COLS];
            let r = region(row, self.transfers);
            cells[0] = F::from_bool(r == Region::Digest);
            if let Region::Update { sender, offset } = r {
                cells[1] = F::from_bool(offset < 2);
                cells[2] = F::from_bool((2..4).contains(&offset));
                cells[3] = F::from_bool(offset >= FIRST_PATH);
                cells[4] = F::from_bool(offset % 2 == 1);
                cells[5] = F::from_bool(offset == FIRST_PATH);
                cells[6] = F::from_bool(sender && offset == OLD_LAST);
                cells[7] = F::from_bool(sender && offset == NEW_LAST);
                cells[8] = F::from_bool(!sender && offset == OLD_LAST);
                cells[9] = F::from_bool(!sender && offset == NEW_LAST);
                cells[10] = F::from_bool(sender && offset == 0);
                cells[11] = F::from_bool(!sender && offset == 0);
            }
            cells[12] = weight_of(row);
            cells[13] = F::from_bool(matches!(r, Region::Update { sender: true, .. }));
            cells[14] = F::from_bool((row + 1) % ROWS_PER_TRANSFER == 0);
            let within = row % ROWS_PER_TRANSFER;
            for k in 0..RANGED.len() {
                let last = SENDER_BASE + (k + 1) * LIMB_BITS as usize - 1;
                cells[15 + k] = F::from_bool(within == last);
            }
            cells[15 + RANGED.len()] = F::from_bool(
                transfer_of(row) + 1 == self.transfers
                    && matches!(r, Region::Update { sender: false, offset: NEW_LAST }),
            );
        }
        Some(RowMajorMatrix::new(values, PREPROCESSED_COLS))
    }

    /// The old state root, then the new one.
    fn num_public_values(&self) -> usize {
        2 * DIGEST
    }

    fn max_constraint_degree(&self) -> Option<usize> {
        Some(4)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for TransferAir {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        let pre = builder.preprocessed().current_slice().to_vec();

        let mark = Marks::<AB::Expr>::read(&pre.iter().map(|&v| v.into()).collect::<Vec<_>>());
        let public: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let (old_root, new_root) = public.split_at(DIGEST);

        let at = |row: &[AB::Var], col: usize, i: usize| -> AB::Expr { row[col + i].into() };
        let out = |row: &[AB::Var], i: usize| -> AB::Expr { row[output() + i].into() };
        let scale = AB::Expr::from_u64(1 << LIMB_BITS);

        perm::eval(builder, &local, PERM);

        let bit: AB::Expr = local[BIT].into();
        builder.assert_bool(bit.clone());
        let rbit: AB::Expr = local[RBIT].into();
        builder.assert_bool(rbit.clone());

        let new_side = mark.new_side.clone();
        let side = |i: usize| -> AB::Expr {
            new_side.clone() * at(&local, NEW, i)
                + (AB::Expr::ONE - new_side.clone()) * at(&local, OLD, i)
        };

        // --- the transaction digest -------------------------------------------
        //
        // Seven fields in one block. L1 recomputes this from the data it was
        // handed, so the fields are bound to what was published and L1 is the
        // one that bounds them; the circuit only has to agree.
        {
            let gate = mark.digest.clone();
            let fields = [SENDER_ID, RECIPIENT_ID, AMOUNT, AMOUNT + 1, FEE, FEE + 1, NONCE];
            for (i, col) in fields.iter().enumerate() {
                builder.assert_zero(gate.clone() * (at(&local, INPUTS, i) - at(&local, *col, 0)));
            }
            for i in fields.len()..WIDTH {
                builder.assert_zero(gate.clone() * at(&local, INPUTS, i));
            }
            for i in 0..DIGEST {
                builder.assert_zero(gate.clone() * (at(&local, TXD, i) - out(&local, i)));
            }
            // What leaves the sender is the amount plus the fee. Two terms,
            // each under 2^30, so the sum stays inside the field.
            let carry: AB::Expr = local[CARRY].into();
            builder.assert_bool(carry.clone());
            builder.assert_zero(
                gate.clone()
                    * (at(&local, TOTAL, 0) - at(&local, AMOUNT, 0) - at(&local, FEE, 0)
                        + carry.clone() * scale.clone()),
            );
            // No carry out of the top limb: a balance is under MAX_MONEY, so a
            // high limb is under 2^21 and this cannot reach a scale.
            builder.assert_zero(
                gate * (at(&local, TOTAL, 1) - at(&local, AMOUNT, 1) - at(&local, FEE, 1) - carry),
            );
        }

        // --- what each update may change ---------------------------------------
        //
        // Stated on an old leaf's first row, where the next row holds the new
        // leaf's own fields.
        for sender in [true, false] {
            let gate = if sender { mark.sender_arith.clone() } else { mark.recipient_arith.clone() };
            let (delta, borrow_col, new_col) = if sender {
                (TOTAL, SENDER_BORROW, SENDER_NEW)
            } else {
                (AMOUNT, RECIPIENT_BORROW, RECIPIENT_NEW)
            };
            let borrow: AB::Expr = local[borrow_col].into();
            builder.assert_zero(gate.clone() * borrow.clone() * (AB::Expr::ONE - borrow.clone()));

            // Ownership and the key tree do not move.
            for i in COUNTER + 1..WIDTH {
                builder.assert_zero(
                    gate.clone() * (at(&next, INPUTS, i) - at(&local, INPUTS, i)),
                );
            }
            if sender {
                // The counter steps once, and the nonce has to be what it was
                // before the step.
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, COUNTER) - at(&local, INPUTS, COUNTER)
                            - AB::Expr::ONE),
                );
                builder.assert_zero(gate.clone() * (at(&local, NONCE, 0) - at(&local, INPUTS, COUNTER)));
                // old = new + total, limb by limb.
                builder.assert_zero(
                    gate.clone()
                        * (at(&local, INPUTS, BALANCE) - at(&next, INPUTS, BALANCE)
                            - at(&local, delta, 0)
                            + borrow.clone() * scale.clone()),
                );
                builder.assert_zero(
                    gate.clone()
                        * (at(&local, INPUTS, BALANCE + 1) - at(&next, INPUTS, BALANCE + 1)
                            - at(&local, delta, 1)
                            - borrow),
                );
            } else {
                builder.assert_zero(
                    gate.clone() * (at(&next, INPUTS, COUNTER) - at(&local, INPUTS, COUNTER)),
                );
                // new = old + amount.
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, BALANCE) - at(&local, INPUTS, BALANCE)
                            - at(&local, delta, 0)
                            + borrow.clone() * scale.clone()),
                );
                builder.assert_zero(
                    gate.clone()
                        * (at(&next, INPUTS, BALANCE + 1) - at(&local, INPUTS, BALANCE + 1)
                            - at(&local, delta, 1)
                            - borrow),
                );
            }
            // Hand the new balance to the range check.
            for limb in 0..LIMBS {
                builder.assert_zero(
                    gate.clone() * (at(&local, new_col, limb) - at(&next, INPUTS, BALANCE + limb)),
                );
            }
        }

        // --- the leaf hash ------------------------------------------------------
        for i in 0..DIGEST {
            builder.assert_zero(mark.leaf_second.clone() * (at(&local, INPUTS, i) - side(i)));
        }
        for i in LEAF_ELEMS - 2 * DIGEST..DIGEST {
            builder.assert_zero(mark.leaf_second.clone() * at(&local, INPUTS + DIGEST, i));
        }

        // --- the paths -----------------------------------------------------------
        for i in 0..DIGEST {
            let left = at(&local, INPUTS, i);
            let right = at(&local, INPUTS + DIGEST, i);
            let sib = at(&local, SIB, i);
            builder.assert_zero(
                mark.path.clone()
                    * (AB::Expr::ONE - bit.clone())
                    * ((left.clone() - side(i)) + (right.clone() - sib.clone())),
            );
            builder.assert_zero(
                mark.path.clone() * bit.clone() * ((left - sib) + (right - side(i))),
            );
        }

        // Each update climbs from the account the transfer names.
        let claimed = mark.sender_region.clone() * at(&local, SENDER_ID, 0)
            + (AB::Expr::ONE - mark.sender_region.clone()) * at(&local, RECIPIENT_ID, 0);
        builder.assert_zero(mark.path_first.clone() * (at(&local, IDX, 0) - claimed));

        // Three roots across two updates: the sender's old is the public one,
        // its new is the recipient's old, and the recipient's new is the public
        // new root.
        //
        // Each transfer starts where the one before it finished, so the public
        // roots bind the two ends of the batch and the carried root binds every
        // join in between.
        for i in 0..DIGEST {
            builder.assert_zero(
                mark.sender_old_last.clone() * (out(&local, i) - at(&local, ROOT, i)),
            );
            builder.assert_zero(
                mark.sender_new_last.clone() * (out(&local, i) - at(&local, MID_ROOT, i)),
            );
            builder.assert_zero(
                mark.recipient_old_last.clone() * (out(&local, i) - at(&local, MID_ROOT, i)),
            );
            builder.assert_zero(
                mark.final_root.clone() * (out(&local, i) - new_root[i].clone()),
            );
        }

        // --- the range checks -------------------------------------------------
        let accumulated = at(&local, RACC, 0) + rbit * mark.weight.clone();
        for (k, end) in mark.limb_end.iter().enumerate() {
            builder.assert_zero(
                end.clone() * (accumulated.clone() - at(&local, RANGED[k].0, 0)),
            );
        }

        // --- what carries between rows ------------------------------------------
        let mut t = builder.when_transition();

        // Each row advances its own side and leaves the other alone.
        for i in 0..DIGEST {
            let advance_new = new_side.clone();
            let advance_old = AB::Expr::ONE - new_side.clone();
            t.assert_zero(advance_old.clone() * (at(&next, OLD, i) - out(&local, i)));
            t.assert_zero(advance_old.clone() * (at(&next, NEW, i) - at(&local, NEW, i)));
            t.assert_zero(advance_new.clone() * (at(&next, NEW, i) - out(&local, i)));
            t.assert_zero(advance_new * (at(&next, OLD, i) - at(&local, OLD, i)));
        }

        // An old path row hands its sibling and its bit to the new row beside
        // it, so an update's two paths cannot diverge.
        let paired = mark.path.clone() * (AB::Expr::ONE - new_side.clone());
        for i in 0..DIGEST {
            t.assert_zero(paired.clone() * (at(&next, SIB, i) - at(&local, SIB, i)));
        }
        t.assert_zero(paired.clone() * (at(&next, BIT, 0) - bit.clone()));
        t.assert_zero(paired * (at(&next, IDX, 0) - at(&local, IDX, 0)));
        let new_path = mark.path.clone() * new_side.clone();
        t.assert_zero(
            new_path * (at(&local, IDX, 0) - bit - at(&next, IDX, 0) - at(&next, IDX, 0)),
        );

        // The root advances once a transfer has finished with both accounts.
        for i in 0..DIGEST {
            t.assert_zero(
                mark.recipient_new_last.clone() * (at(&next, ROOT, i) - out(&local, i)),
            );
            t.assert_zero(
                (AB::Expr::ONE - mark.recipient_new_last.clone())
                    * (at(&next, ROOT, i) - at(&local, ROOT, i)),
            );
        }

        // Everything about the transfer holds for the length of it.
        let within_transfer = AB::Expr::ONE - mark.transfer_last.clone();
        for col in TXD..=RECIPIENT_NEW + LIMBS - 1 {
            t.assert_zero(
                within_transfer.clone() * (at(&next, col, 0) - at(&local, col, 0)),
            );
        }

        // The range accumulator takes this row's bit and empties when a value
        // has had all of its.
        let closing: AB::Expr = mark
            .limb_end
            .iter()
            .fold(AB::Expr::ZERO, |acc, m| acc + m.clone());
        t.assert_zero(at(&next, RACC, 0) - (AB::Expr::ONE - closing) * accumulated);

        let mut first = builder.when_first_row();
        first.assert_zero(at(&local, RACC, 0));
        for i in 0..DIGEST {
            first.assert_zero(at(&local, ROOT, i) - old_root[i].clone());
        }
    }
}

/// Everything one transfer's trace needs, read from the tree as it stands
/// before the transfer and again between the two updates.
pub struct Witness {
    pub tx: Transfer,
    /// The root this transfer starts from.
    pub old_root: Digest,
    pub sender_before: Account,
    pub sender_after: Account,
    pub recipient_before: Account,
    pub recipient_after: Account,
    /// The sender's path, from the tree before either write.
    pub sender_siblings: Vec<Digest>,
    /// The recipient's, from the tree after the sender's write.
    pub recipient_siblings: Vec<Digest>,
    /// The root between the two updates.
    pub mid_root: Digest,
}

/// Apply a transfer to the tree and collect what proving it needs.
///
/// The two sets of siblings are read at different moments on purpose: the
/// recipient's path climbs through the tree the sender's write left behind, so
/// reading both up front would prove the wrong thing.
///
/// # Panics
///
/// If the sender cannot cover the amount and the fee, or the nonce does not
/// match the sender's counter. The circuit cannot express a failed transfer, so
/// a caller has to have checked it.
pub fn prepare(tree: &mut StateTree, h: &Hasher, tx: &Transfer) -> Witness {
    let old_root = tree.root();
    let sender_before = tree.account(tx.sender_id);
    let recipient_before_read = tree.account(tx.recipient_id);
    assert_eq!(tx.nonce, sender_before.leaf_counter, "the nonce is not the counter");
    let total = tx.amount.checked_add(tx.fee).expect("amount plus fee overflows");
    assert!(sender_before.balance >= total, "the sender cannot cover it");

    let sender_siblings = tree.path(tx.sender_id);
    let mut sender_after = sender_before;
    sender_after.balance -= total;
    sender_after.leaf_counter += 1;
    tree.set(h, tx.sender_id, sender_after);
    let mid_root = tree.root();

    let recipient_before = tree.account(tx.recipient_id);
    debug_assert_eq!(recipient_before, recipient_before_read);
    let recipient_siblings = tree.path(tx.recipient_id);
    let mut recipient_after = recipient_before;
    recipient_after.balance += tx.amount;
    tree.set(h, tx.recipient_id, recipient_after);

    Witness {
        tx: *tx,
        old_root,
        sender_before,
        sender_after,
        recipient_before,
        recipient_after,
        sender_siblings,
        recipient_siblings,
        mid_root,
    }
}

fn limb(value: u64, index: usize) -> u64 {
    (value >> (index as u32 * LIMB_BITS)) & ((1 << LIMB_BITS) - 1)
}

/// Build the trace for a batch of transfers.
///
/// # Panics
///
/// If a path is not [`PATH_LEVELS`] deep.
pub fn generate_trace(batch: &[Witness]) -> RowMajorMatrix<F> {
    assert!(!batch.is_empty(), "no transfers to prove");
    let height = (batch.len() * ROWS_PER_TRANSFER).next_power_of_two();
    let mut values = vec![F::ZERO; height * WIDTH_COLS];
    let h = Hasher::new();

    // Carried columns hold whatever the last transfer left them at, which is
    // what the padding rows past the batch keep.
    let mut carried = vec![F::ZERO; RECIPIENT_NEW + LIMBS];
    let mut side_value = [[F::ZERO; DIGEST_ELEMS]; 2];
    let mut racc = F::ZERO;
    // The root each transfer starts from: the first one's, then whatever the
    // transfer before it reached.
    let mut root = batch[0].old_root;

    for row in 0..height {
        let start = row * WIDTH_COLS;
        let r = region(row, batch.len());
        let transfer = row / ROWS_PER_TRANSFER;

        // At the start of a transfer, lay out everything it carries.
        if r != Region::Padding && row % ROWS_PER_TRANSFER == 0 {
            let w = &batch[transfer];
            let total = w.tx.amount + w.tx.fee;
            carried = vec![F::ZERO; RECIPIENT_NEW + LIMBS];
            let digest = w.tx.digest(&h);
            carried[TXD..TXD + DIGEST].copy_from_slice(&digest);
            carried[SENDER_ID] = F::from_u32(w.tx.sender_id);
            carried[RECIPIENT_ID] = F::from_u32(w.tx.recipient_id);
            for i in 0..LIMBS {
                carried[AMOUNT + i] = F::from_u64(limb(w.tx.amount, i));
                carried[FEE + i] = F::from_u64(limb(w.tx.fee, i));
                carried[TOTAL + i] = F::from_u64(limb(total, i));
                carried[SENDER_NEW + i] = F::from_u64(limb(w.sender_after.balance, i));
                carried[RECIPIENT_NEW + i] = F::from_u64(limb(w.recipient_after.balance, i));
            }
            carried[NONCE] = F::from_u32(w.tx.nonce);
            carried[MID_ROOT..MID_ROOT + DIGEST].copy_from_slice(&w.mid_root);
        }

        {
            let cells = &mut values[start..start + WIDTH_COLS];
            cells[..carried.len()].copy_from_slice(&carried);
            cells[RACC] = racc;
            cells[ROOT..ROOT + DIGEST].copy_from_slice(&root);
            cells[OLD..OLD + DIGEST].copy_from_slice(&side_value[0]);
            cells[NEW..NEW + DIGEST].copy_from_slice(&side_value[1]);
        }

        // The bits of the values the circuit has to bound itself.
        let within = row % ROWS_PER_TRANSFER;
        let mut weight = F::ZERO;
        if r != Region::Padding && (SENDER_BASE..SENDER_BASE + RANGE_BITS).contains(&within) {
            let n = within - SENDER_BASE;
            let (col, _) = RANGED[n / LIMB_BITS as usize];
            let value = carried[col].as_canonical_u32();
            let b = (value >> (n % LIMB_BITS as usize)) & 1;
            values[start + RBIT] = F::from_u32(b);
            weight = F::from_u64(1 << (n % LIMB_BITS as usize));
        }

        let which = match r {
            Region::Update { offset, .. } => offset % 2,
            _ => 0,
        };

        let state = match r {
            Region::Digest => {
                let w = &batch[transfer];
                let mut state = [F::ZERO; WIDTH];
                let elements = w.tx.to_elements();
                state[..elements.len()].copy_from_slice(&elements);
                let total = w.tx.amount + w.tx.fee;
                values[start + CARRY] = F::from_u64(
                    u64::from(limb(w.tx.amount, 0) + limb(w.tx.fee, 0) != limb(total, 0)),
                );
                state
            }
            Region::Update { sender, offset } => {
                let w = &batch[transfer];
                let accounts = if sender {
                    [w.sender_before, w.sender_after]
                } else {
                    [w.recipient_before, w.recipient_after]
                };
                let fields = accounts[which].to_elements();
                if offset == 0 {
                    // The borrow this account's arithmetic needs.
                    let (col, before, after, delta) = if sender {
                        (
                            SENDER_BORROW,
                            w.sender_before.balance,
                            w.sender_after.balance,
                            w.tx.amount + w.tx.fee,
                        )
                    } else {
                        (
                            RECIPIENT_BORROW,
                            w.recipient_after.balance,
                            w.recipient_before.balance,
                            w.tx.amount,
                        )
                    };
                    // old == new + delta on the low limb, so the borrow is one
                    // exactly when the low limbs do not subtract cleanly.
                    let borrow = u64::from(limb(before, 0) != limb(after, 0) + limb(delta, 0));
                    values[start + col] = F::from_u64(borrow);
                }
                let mut state = [F::ZERO; WIDTH];
                match offset {
                    0 | 1 => state.copy_from_slice(&fields[..WIDTH]),
                    2 | 3 => {
                        state[..DIGEST].copy_from_slice(&side_value[which]);
                        state[DIGEST..DIGEST + LEAF_ELEMS - WIDTH]
                            .copy_from_slice(&fields[WIDTH..]);
                    }
                    _ => {
                        let level = (offset - FIRST_PATH) / 2;
                        let (index, siblings) = if sender {
                            (w.tx.sender_id, &w.sender_siblings)
                        } else {
                            (w.tx.recipient_id, &w.recipient_siblings)
                        };
                        let bit = (index as u64 >> level) & 1;
                        let sibling = siblings[level];
                        {
                            let cells = &mut values[start..start + WIDTH_COLS];
                            cells[SIB..SIB + DIGEST].copy_from_slice(&sibling);
                            cells[BIT] = F::from_u64(bit);
                            cells[IDX] = F::from_u64(index as u64 >> level);
                        }
                        let running = side_value[which];
                        let (left, right) =
                            if bit == 0 { (running, sibling) } else { (sibling, running) };
                        state[..DIGEST].copy_from_slice(&left);
                        state[DIGEST..].copy_from_slice(&right);
                    }
                }
                state
            }
            // Laid out but not yet constrained: an honest permutation of zeros.
            Region::KeyPath { .. } | Region::Signature { .. } | Region::Padding => {
                [F::ZERO; WIDTH]
            }
        };

        let cells = &mut values[start..start + WIDTH_COLS];
        let produced = perm::fill(cells, PERM, state);
        side_value[which] = produced;
        if let Region::Update { sender: false, offset: NEW_LAST } = r {
            root = produced;
        }

        racc = if weight == F::ZERO {
            racc
        } else {
            racc + values[start + RBIT] * weight
        };
        if r != Region::Padding {
            let n = within.wrapping_sub(SENDER_BASE);
            if within >= SENDER_BASE && n < RANGE_BITS && (n + 1) % LIMB_BITS as usize == 0 {
                racc = F::ZERO;
            }
        }
    }

    RowMajorMatrix::new(values, WIDTH_COLS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transfer_is_six_hundred_and_sixty_one_rows() {
        assert_eq!(UPDATE_ROWS, 64);
        assert_eq!(SENDER_BASE, 1);
        assert_eq!(RECIPIENT_BASE, 65);
        assert_eq!(KEY_PATH_BASE, 129);
        assert_eq!(SIGNATURE_BASE, 149);
        assert_eq!(ROWS_PER_TRANSFER, 661);
    }

    /// The range bits have to fit in the rows before the row that checks them.
    #[test]
    fn the_range_bits_fit() {
        assert_eq!(RANGE_BITS, 90);
        assert!(SENDER_BASE + RANGE_BITS <= ROWS_PER_TRANSFER);
    }

    /// Regions tile a transfer with nothing left over.
    #[test]
    fn the_regions_tile_a_transfer() {
        let mut seen = vec![0usize; ROWS_PER_TRANSFER];
        for row in 0..ROWS_PER_TRANSFER {
            seen[row] += match region(row, 1) {
                Region::Digest | Region::Update { .. } | Region::KeyPath { .. }
                | Region::Signature { .. } => 1,
                Region::Padding => 0,
            };
        }
        assert!(seen.iter().all(|&n| n == 1), "a row belongs to no region");
        assert_eq!(region(ROWS_PER_TRANSFER, 1), Region::Padding);
    }
}
