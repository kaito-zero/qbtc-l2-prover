//! Binding a batch's payouts to its proof.
//!
//! When L1 releases the fee total straight from the pool, someone has to be
//! named to receive it, and nothing in the state transition names them. The
//! fix costs no constraints: append a hash of the payouts to the public
//! values. The transcript absorbs every public value, so a proof made for one
//! payout hash does not verify for another, although no constraint reads it.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_mersenne_31::Mersenne31 as F;
use p3_uni_stark::{prove_with_preprocessed, setup_preprocessed, verify_with_preprocessed};
use qbtc_l2_merkle_air::config::{Fri, config};
use qbtc_l2_merkle_air::exit::{Exit, ExitAir, PATH_LEVELS, exit_digest, generate_trace};
use qbtc_l2_state::hash::Hasher;
use qbtc_l2_state::limbs::{PKH_LIMBS, pkh_to_limbs};
use qbtc_l2_state::state::{Account, StateTree};

/// The exit circuit with nine more public values that no constraint reads.
struct WithPayouts(ExitAir);

impl BaseAir<F> for WithPayouts {
    fn width(&self) -> usize {
        BaseAir::<F>::width(&self.0)
    }
    fn num_public_values(&self) -> usize {
        BaseAir::<F>::num_public_values(&self.0) + PKH_LIMBS
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        BaseAir::<F>::main_next_row_columns(&self.0)
    }
    fn preprocessed_width(&self) -> usize {
        BaseAir::<F>::preprocessed_width(&self.0)
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.0.preprocessed_trace()
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for WithPayouts {
    fn eval(&self, builder: &mut AB) {
        self.0.eval(builder);
    }
}

#[test]
fn a_proof_is_tied_to_the_payout_hash_it_was_made_for() {
    let h = Hasher::new();
    let mut tree = StateTree::new(&h, PATH_LEVELS as u32);
    let mut a = Account::empty();
    a.balance = 50_000;
    a.leaf_counter = 3;
    a.l1_owner_pkh = [40; 32];
    tree.set(&h, 5, a);
    let list = vec![Exit::read(&tree, 5)];

    let with = |payouts: [u8; 32]| -> Vec<F> {
        let mut public = tree.root().to_vec();
        public.extend_from_slice(&exit_digest(&list));
        public.extend_from_slice(&pkh_to_limbs(&payouts));
        public
    };
    let mine = with([1; 32]);

    let air = WithPayouts(ExitAir::new(1));
    let cfg = config(Fri::default());
    let (pd, vk) = setup_preprocessed(&cfg, &air, 6).unwrap().unwrap();
    let (trace, _) = generate_trace(&list);
    let proof = prove_with_preprocessed(&cfg, &air, trace, &mine, Some(&pd)).unwrap();
    println!("N=1 exit proof: {} bytes", postcard::to_allocvec(&proof).unwrap().len());

    verify_with_preprocessed(&cfg, &air, &proof, &mine, Some(&vk)).expect("the honest proof");
    assert!(
        verify_with_preprocessed(&cfg, &air, &proof, &with([2; 32]), Some(&vk)).is_err(),
        "the proof verified for someone else's payouts",
    );
    // One unit in the last limb is enough.
    let mut near = mine.clone();
    *near.last_mut().unwrap() += F::ONE;
    assert!(verify_with_preprocessed(&cfg, &air, &proof, &near, Some(&vk)).is_err());
}
