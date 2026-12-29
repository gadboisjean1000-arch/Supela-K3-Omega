(* ========================================================================== *)
(* Supela-K3-Omega — Surface / Draft (hors-Fond)                              *)
(* Specification Formelle Coq : Noyau Relationnel Intemporel                  *)
(* 8 theoremes prouves, 0 Admitted.                                           *)
(* ========================================================================== *)

From Coq Require Import ZArith Lia.
Open Scope Z_scope.

Section RelationalCocycle.

  Variable E : Type.
  Variable zero : E.

  Definition holonomy (r : E -> E -> Z) (x y z : E) : Z :=
    r x y + r y z + r z x.

  (* 1. Si r derive d'un potentiel scalaire phi, alors l'holonomie est nulle. *)
  Theorem holonomy_zero_from_potential :
    forall (r : E -> E -> Z) (phi : E -> Z),
      (forall x y, r x y = phi y - phi x) ->
      forall x y z, holonomy r x y z = 0.
  Proof.
    intros r phi Hpot x y z.
    unfold holonomy.
    rewrite (Hpot x y), (Hpot y z), (Hpot z x).
    lia.
  Qed.

  (* 2. Si r est antisymetrique, nulle sur la diagonale et d'holonomie nulle,
        alors phi(x) := r(zero, x) verifie phi(zero) = 0 et r(x, y) = phi(y) - phi(x). *)
  Theorem potential_from_zero_holonomy :
    forall (r : E -> E -> Z),
      (forall x, r x x = 0) ->
      (forall x y, r x y = - r y x) ->
      (forall x y z, holonomy r x y z = 0) ->
      let phi := fun x => r zero x in
      phi zero = 0 /\ forall x y, r x y = phi y - phi x.
  Proof.
    intros r Hid Hskew Hhol phi.
    split.
    - unfold phi. apply Hid.
    - intros x y.
      unfold phi.
      specialize (Hhol zero x y).
      unfold holonomy in Hhol.
      rewrite (Hskew y zero) in Hhol.
      lia.
  Qed.

  (* 3. Unicite du potentiel ancre au Zero. *)
  Theorem zero_potential_unique :
    forall (r : E -> E -> Z) (phi1 phi2 : E -> Z),
      phi1 zero = 0 ->
      phi2 zero = 0 ->
      (forall x y, r x y = phi1 y - phi1 x) ->
      (forall x y, r x y = phi2 y - phi2 x) ->
      forall x, phi1 x = phi2 x.
  Proof.
    intros r phi1 phi2 H1z H2z H1 H2 x.
    assert (Heq : r zero x = r zero x) by reflexivity.
    rewrite (H1 zero x) in Heq at 1.
    rewrite (H2 zero x) in Heq.
    lia.
  Qed.

  (* 4. Une holonomie non nulle interdit l'existence de tout potentiel scalaire. *)
  Theorem nonzero_holonomy_forbids_potential :
    forall (r : E -> E -> Z) (x y z : E),
      holonomy r x y z <> 0 ->
      ~ exists phi : E -> Z, forall a b, r a b = phi b - phi a.
  Proof.
    intros r x y z Hnz [phi Hpot].
    apply Hnz.
    exact (holonomy_zero_from_potential r phi Hpot x y z).
  Qed.

  (* 9. Renverser l'orientation d'un cycle inverse le signe de son holonomie/affinite. *)
  Theorem cycle_affinity_antisymmetric :
    forall (r : E -> E -> Z),
      (forall x y, r x y = - r y x) ->
      forall x y z, holonomy r x z y = - holonomy r x y z.
  Proof.
    intros r Hskew x y z.
    unfold holonomy.
    rewrite (Hskew x z), (Hskew z y), (Hskew y x).
    lia.
  Qed.

End RelationalCocycle.

(* 5. Toute reparametrisation strictement croissante preserve l'ordre strict. *)
Theorem monotone_clock_preserves_order :
  forall (f : Z -> Z),
    (forall a b, a < b -> f a < f b) ->
    forall a b, a < b <-> f a < f b.
Proof.
  intros f Hmono a b.
  split.
  - apply Hmono.
  - intros Hfab.
    destruct (Z.lt_trichotomy a b) as [Hlt | [Heq | Hgt]].
    + exact Hlt.
    + subst b. lia.
    + specialize (Hmono b a Hgt). lia.
Qed.

Section TimelessDynamics.

  Variable Cfg : Type.
  Variable zero_cfg : Cfg.
  Variable T : Cfg -> Cfg.
  Variable P : Cfg -> Cfg.
  Variable U : Cfg -> Z.

  (* 6. No-Go deterministe : si T(0) = 0 alors T^n(0) = 0 pour tout rang n. *)
  Theorem zero_fixed_point_iter_nogo :
    T zero_cfg = zero_cfg ->
    forall n : nat, Nat.iter n T zero_cfg = zero_cfg.
  Proof.
    intros Hfix n.
    induction n as [| n IH].
    - reflexivity.
    - simpl. rewrite IH. exact Hfix.
  Qed.

  (* 7. Equivariance iteree : si T commute avec P, alors T^n commute avec P pour tout n. *)
  Theorem equivariance_iter :
    (forall c : Cfg, T (P c) = P (T c)) ->
    forall (n : nat) (c : Cfg), Nat.iter n T (P c) = P (Nat.iter n T c).
  Proof.
    intros Heq n c.
    induction n as [| n IH].
    - reflexivity.
    - simpl. rewrite IH. exact (Heq (Nat.iter n T c)).
  Qed.

  (* 8. Conservation de l'invariance energetique le long de toute orbite T^n. *)
  Theorem perm_invariant_energy_preservation :
    (forall c : Cfg, U (P c) = U c) ->
    (forall c : Cfg, T (P c) = P (T c)) ->
    forall (n : nat) (c : Cfg), U (Nat.iter n T (P c)) = U (Nat.iter n T c).
  Proof.
    intros Hinv Heq n c.
    rewrite (equivariance_iter Heq n c).
    exact (Hinv (Nat.iter n T c)).
  Qed.

End TimelessDynamics.

Section LorentzProvenance.

  (* 10. Invariance algebrique de l'intervalle de Minkowski sous boost rationnel (a, b). *)
  Theorem lorentz_interval_invariant :
    forall (a b t x : Z),
      (a * t - b * x) * (a * t - b * x) - (a * x - b * t) * (a * x - b * t) =
      (a * a - b * b) * (t * t - x * x).
  Proof.
    intros a b t x.
    nia.
  Qed.

  (* 11. Preservation stricte de l'ordre causal pour tout evenement du genre temps. *)
  Theorem timelike_causal_order_preserved_lorentz :
    forall (a b t x : Z),
      a > 0 ->
      a * a > b * b ->
      t > 0 ->
      t * t > x * x ->
      a * t - b * x > 0.
  Proof.
    intros a b t x Ha Hab Ht Htx.
    assert (Hsq : (a * t) * (a * t) > (b * x) * (b * x)) by nia.
    nia.
  Qed.

End LorentzProvenance.
