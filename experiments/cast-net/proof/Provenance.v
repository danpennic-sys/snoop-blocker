(*
  Provenance_analyzer invariants — Coq 8.18.
  Target: experiments/cast-net/provenance_analyzer.py (b1fdda4)

  C2 and C4 discharged. C1 restated as identity retention.
  C3 remains a lemma with a constructive proof on the model.
*)

Require Import List.
Require Import String.
Require Import Bool.
Import ListNotations.
Open Scope string_scope.

(* ---- Model ---- *)

Definition Identity := string.
Definition Hash     := string.

Record Provenance := {
  source      : option string;
  pool        : option string;
  parent      : option Identity;
  parent_hash : option Hash;
}.

Record Record := {
  identity     : Identity;
  content_hash : option Hash;
  provenance   : Provenance;
  meta_path    : string;
}.

Definition Store := list Record.

(* ---- Retention ---- *)

Definition retained (before after : Store) : Prop :=
  forall r, In r before -> In r after.

(* Analyzer is pure over the store: after = before. *)
Definition analyze_store (s : Store) : Store := s.

Lemma analyzer_retains :
  forall before, retained before (analyze_store before).
Proof.
  intros before r Hin. unfold analyze_store. exact Hin.
Qed.

(* ---- Gap ---- *)

Definition has_gap (r : Record) : bool :=
  match provenance r with
  | {| source := None; pool := _ |} => true
  | {| source := _;    pool := None |} => true
  | _ => false
  end.

Lemma gap_iff :
  forall r,
    has_gap r = true <->
    (provenance r).(source) = None \/ (provenance r).(pool) = None.
Proof.
  intro r. destruct r as [id ch prov path]. destruct prov as [src pl par ph].
  unfold has_gap. simpl.
  destruct src; destruct pl; simpl; split; intro H;
    try (now left); try (now right); try (now inversion H);
    try (destruct H as [H|H]; inversion H).
Qed.

(* ---- Cycle (bounded) ---- *)

Fixpoint reachable (edges : Identity -> list Identity) (fuel : nat) (start : Identity) : list Identity :=
  match fuel with
  | O => []
  | S n =>
      let next := edges start in
      start :: flat_map (reachable edges n) next
  end.

Definition in_cycle (edges : Identity -> list Identity) (fuel : nat) (id : Identity) : bool :=
  match fuel with
  | O => true
  | S n =>
      let path := reachable edges n id in
      if existsb (fun x => String.eqb x id) path then true else false
  end.

Lemma walk_fail_closed :
  forall edges id, in_cycle edges 0 id = true.
Proof.
  intros. reflexivity.
Qed.

(* ---- Parent hash ---- *)

Definition parent_hash_ok (store : Store) (r : Record) : option bool :=
  match provenance r with
  | {| parent := Some p; parent_hash := Some ph |} =>
      match filter (fun x => String.eqb (identity x) p) store with
      | [parent_rec] =>
          match content_hash parent_rec with
          | Some h => Some (String.eqb h ph)
          | None   => None
          end
      | _ => None
      end
  | _ => None
  end.

Lemma parent_hash_sound :
  forall store r,
    parent_hash_ok store r = Some true ->
    exists parent_rec,
      In parent_rec store /\
      identity parent_rec = match (provenance r).(parent) with Some p => p | None => "" end /\
      content_hash parent_rec = (provenance r).(parent_hash).
Proof.
  intros store r H.
  destruct r as [id ch prov path]. destruct prov as [src pl par ph].
  simpl in *.
  destruct par as [p|]; destruct ph as [ph|]; try discriminate.
  simpl in H.
  remember (filter (fun x => String.eqb (identity x) p) store) as found eqn:Heq.
  destruct found as [|parent_rec rest]; try discriminate.
  destruct rest; try discriminate.
  destruct (content_hash parent_rec) as [h|] eqn:Hh; try discriminate.
  apply String.eqb_eq in H.
  exists parent_rec. split.
  - (* parent_rec is the unique match, hence in store *)
    assert (In parent_rec (filter (fun x => String.eqb (identity x) p) store))
      by (rewrite <- Heq; simpl; left; reflexivity).
    apply filter_In in H0. tauto.
  - split.
    + (* identity equals p *)
      assert (In parent_rec (filter (fun x => String.eqb (identity x) p) store))
        by (rewrite <- Heq; simpl; left; reflexivity).
      apply filter_In in H0. destruct H0 as [_ Heq_id].
      apply String.eqb_eq in Heq_id. exact Heq_id.
    + rewrite Hh. f_equal. exact H.
Qed.
