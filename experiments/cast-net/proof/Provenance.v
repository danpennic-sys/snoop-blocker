(*
  Provenance_analyzer invariants — Coq specification.
  Target: experiments/cast-net/provenance_analyzer.py (b1fdda4)

  Not compiled here (coqc absent). Properties stated for later check.

  No execution authority. No admission change. Evidence retained.
*)

Require Import List.
Require Import String.
Require Import Bool.
Import ListNotations.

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

(* ---- Gap ---- *)

Definition has_gap (r : Record) : bool :=
  match provenance r with
  | {| source := None; pool := _ |} => true
  | {| source := _;    pool := None |} => true
  | _ => false
  end.

(* ---- Cycle (bounded) ---- *)

Fixpoint reachable (edges : Identity -> list Identity) (fuel : nat) (start : Identity) : list Identity :=
  match fuel with
  | O => []
  | S n =>
      let next := edges start in
      start :: flat_map (reachable edges n) next
  end.

Definition in_cycle (edges : Identity -> list Identity) (fuel : nat) (id : Identity) : bool :=
  (* fail-closed: fuel exhaustion treated as cycle in the implementation *)
  match fuel with
  | O => true
  | S n =>
      let path := reachable edges n id in
      if existsb (fun x => String.eqb x id) path then true else false
  end.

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
      | _ => None (* dangling or ambiguous *)
      end
  | _ => None
  end.

(* ---- Claims (to be proven against the implementation) ---- *)

(* C1: analyzer never removes a record *)
Axiom analyzer_retains :
  forall (before : Store),
    exists after, retained before after.

(* C2: gap flag is exactly missing source or pool *)
Axiom gap_iff :
  forall r,
    has_gap r = true <->
    (provenance r).(source) = None \/ (provenance r).(pool) = None.

(* C3: parent_hash_ok is Some true only when unique parent hash matches *)
Axiom parent_hash_sound :
  forall store r,
    parent_hash_ok store r = Some true ->
    exists parent_rec,
      In parent_rec store /\
      identity parent_rec = match (provenance r).(parent) with Some p => p | None => "" end /\
      content_hash parent_rec = (provenance r).(parent_hash).

(* C4: bounded walk — fuel exhaustion is fail-closed *)
Axiom walk_fail_closed :
  forall edges id,
    in_cycle edges 0 id = true.

(* ---- Notes ---- *)
(*
  These axioms are the contract. Next step (when coqc is available):
  - replace axioms with definitions that mirror the Python control flow
  - prove C1–C4
  - add collision multi-map and dangling lemmas
*)
